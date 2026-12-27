# Contributing to Parrot Recon

Thanks for helping improve **Parrot Recon**!

## Workflow

1. Fork the repository and create a branch from `main`.
2. Keep changes focused and documented (update `README.md` or the [Wiki](https://github.com/parrotassassin15/parrot-recon/wiki) when adding flags or environment variables).
3. Run the local checks before opening a pull request.

## Local Checks

```bash
# 1. Shell syntax & lint
bash -n parrot-recon.sh install-archlinux.sh install-debian.sh tools/*.sh
shellcheck --severity=warning *.sh tools/*.sh

# 2. Python syntax & unit tests
python3 -m py_compile webdav/serve_results.py mailserver/sendemail.py tools/export_reports.py tests/test_parrot_recon.py
python3 -m unittest discover -s tests -v

# 3. Go tools check
(cd tools && go vet ./...)
```

## Security & Responsible Use

- Never commit real target scan artifacts (`results/`), API keys, or credentials.
- All active scanning features must respect scope exclusions (`-e`), rate limits (`-R`/`-rl`), and opt-in flags (`-O`/`--owasp`).
