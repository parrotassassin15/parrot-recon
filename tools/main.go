package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type headerList []string

func (h *headerList) String() string {
	return strings.Join(*h, ", ")
}

func (h *headerList) Set(value string) error {
	*h = append(*h, value)
	return nil
}

type dbSignature struct {
	Name string
	Re   *regexp.Regexp
}

var dbSignatures = []dbSignature{
	{Name: "MySQL syntax error", Re: regexp.MustCompile(`You have an error in your SQL syntax`)},
	{Name: "SQLSTATE error", Re: regexp.MustCompile(`SQLSTATE\[`)},
	{Name: "Oracle ORA error", Re: regexp.MustCompile(`ORA-[0-9]{4,5}`)},
	{Name: "PostgreSQL error", Re: regexp.MustCompile(`PostgreSQL.*ERROR`)},
	{Name: "SQLite3 exception", Re: regexp.MustCompile(`SQLite3::SQLException`)},
	{Name: "MSSQL unclosed quote", Re: regexp.MustCompile(`Unclosed quotation mark after the character string`)},
	{Name: "Microsoft OLE DB error", Re: regexp.MustCompile(`Microsoft OLE DB Provider`)},
}

var payloads = []string{`'`, `"`}

type httpHeader struct {
	Key   string
	Value string
}

func parseHeaders(rawHeaders []string) []httpHeader {
	var parsed []httpHeader
	if envHeaders := strings.TrimSpace(os.Getenv("RECON_HEADERS")); envHeaders != "" {
		for _, part := range strings.FieldsFunc(envHeaders, func(r rune) bool {
			return r == '\n' || r == ';'
		}) {
			part = strings.TrimSpace(part)
			if part != "" {
				rawHeaders = append(rawHeaders, part)
			}
		}
	}
	for _, raw := range rawHeaders {
		idx := strings.IndexByte(raw, ':')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(raw[:idx])
		v := strings.TrimSpace(raw[idx+1:])
		if k != "" {
			parsed = append(parsed, httpHeader{Key: k, Value: v})
		}
	}
	return parsed
}

func applyHeaders(req *http.Request, headers []httpHeader) {
	hasUA := false
	for _, h := range headers {
		req.Header.Set(h.Key, h.Value)
		if strings.EqualFold(h.Key, "User-Agent") {
			hasUA = true
		}
	}
	if !hasUA {
		req.Header.Set("User-Agent", "parrot-recon-sqlprobe/1.0")
	}
}

func doRequest(client *http.Client, method, targetURL, body string, headers []httpHeader) (string, error) {
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		return "", err
	}
	applyHeaders(req, headers)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	// Cap read at 2 MiB to avoid memory spikes on large responses.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func matchSignatures(body string) map[string]bool {
	matches := make(map[string]bool)
	for _, sig := range dbSignatures {
		if sig.Re.MatchString(body) {
			matches[sig.Name] = true
		}
	}
	return matches
}

func probeURL(client *http.Client, rawURL string, headers []httpHeader, outMu *sync.Mutex, findings *int64) {
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return
	}

	query := parsed.Query()
	if len(query) > 0 {
		baselineBody, err := doRequest(client, http.MethodGet, rawURL, "", headers)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[-] Baseline GET failed for %s: %v\n", rawURL, err)
			return
		}
		baselineMatches := matchSignatures(baselineBody)

		keys := make([]string, 0, len(query))
		for k := range query {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, param := range keys {
			origVal := query.Get(param)
			for _, payload := range payloads {
				uCopy := *parsed
				qCopy := uCopy.Query()
				qCopy.Set(param, origVal+payload)
				uCopy.RawQuery = qCopy.Encode()
				testURL := uCopy.String()

				body, err := doRequest(client, http.MethodGet, testURL, "", headers)
				if err != nil {
					continue
				}
				for _, sig := range dbSignatures {
					if sig.Re.MatchString(body) && !baselineMatches[sig.Name] {
						atomic.AddInt64(findings, 1)
						outMu.Lock()
						fmt.Printf("[+] SQL Error (%s) | param=%s | payload=%s | url=%s\n", sig.Name, param, payload, testURL)
						outMu.Unlock()
						break
					}
				}
			}
		}
		return
	}

	// No query parameters: test baseline vs injected POST on username parameter.
	baselineForm := url.Values{"username": {"baseline"}, "password": {"p"}}.Encode()
	baselineBody, err := doRequest(client, http.MethodPost, rawURL, baselineForm, headers)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] Baseline POST failed for %s: %v\n", rawURL, err)
		return
	}
	baselineMatches := matchSignatures(baselineBody)

	for _, payload := range payloads {
		form := url.Values{"username": {payload}, "password": {"p"}}.Encode()
		body, err := doRequest(client, http.MethodPost, rawURL, form, headers)
		if err != nil {
			continue
		}
		for _, sig := range dbSignatures {
			if sig.Re.MatchString(body) && !baselineMatches[sig.Name] {
				atomic.AddInt64(findings, 1)
				outMu.Lock()
				fmt.Printf("[+] SQL Error (%s) | param=username (POST) | payload=%s | url=%s\n", sig.Name, payload, rawURL)
				outMu.Unlock()
				break
			}
		}
	}
}

func loadURLs(listPath, singleTarget string) ([]string, error) {
	seen := make(map[string]struct{})
	var urls []string

	if listPath != "" {
		f, err := os.Open(listPath)
		if err != nil {
			return nil, err
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if _, ok := seen[line]; !ok {
				seen[line] = struct{}{}
				urls = append(urls, line)
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
		return urls, nil
	}

	if singleTarget != "" {
		urls = append(urls, strings.TrimSpace(singleTarget))
	}
	return urls, nil
}

func printUsage() {
	fmt.Println("Usage: sqlprobe (-t <url> | -l <urls_file>) [options]")
	fmt.Println("Options:")
	flag.PrintDefaults()
}

func main() {
	var (
		flagHelp    = flag.Bool("h", false, "Print usage and exit")
		flagTarget  = flag.String("t", "", "Target URL to probe")
		flagList    = flag.String("l", "", "File containing target URLs (one per line)")
		flagThreads = flag.Int("T", 5, "Number of concurrent worker threads")
		flagTimeout = flag.Int("timeout", 5, "HTTP request timeout in seconds")
		flagHeaders headerList
	)
	flag.Var(&flagHeaders, "H", "Custom HTTP header (repeatable, e.g. -H 'Authorization: Bearer ...')")
	flag.Usage = printUsage
	flag.Parse()

	if *flagHelp {
		printUsage()
		os.Exit(0)
	}

	if *flagList == "" && *flagTarget == "" {
		fmt.Fprintln(os.Stderr, "[-] Error: provide -t <url> or -l <urls_file>")
		printUsage()
		os.Exit(1)
	}

	threads := *flagThreads
	if threads < 1 {
		threads = 1
	}
	timeoutSec := *flagTimeout
	if timeoutSec < 1 {
		timeoutSec = 5
	}

	urls, err := loadURLs(*flagList, *flagTarget)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] Error reading URLs: %v\n", err)
		os.Exit(1)
	}
	if len(urls) == 0 {
		fmt.Println("[*] No URLs to probe.")
		return
	}

	headers := parseHeaders(flagHeaders)
	client := &http.Client{
		Timeout: time.Duration(timeoutSec) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	fmt.Printf("[*] Probing %d URL(s) with %d thread(s) (timeout=%ds)\n", len(urls), threads, timeoutSec)

	jobs := make(chan string)
	var wg sync.WaitGroup
	var outMu sync.Mutex
	var findings int64

	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for u := range jobs {
				probeURL(client, u, headers, &outMu, &findings)
			}
		}()
	}

	for _, u := range urls {
		jobs <- u
	}
	close(jobs)
	wg.Wait()

	fmt.Printf("[*] SQL error probe complete: %d potential finding(s)\n", atomic.LoadInt64(&findings))
}
