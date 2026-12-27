#!/bin/bash

# banner
cat << "EOF"                                         
    ____  ____ _______________  / /______   ________  _________  ____ 
   / __ \/ __ `/ ___/ ___/ __ \/ __/ ___/  / ___/ _ \/ ___/ __ \/ __ \
  / /_/ / /_/ / /  / /  / /_/ / /_(__  )  / /  /  __/ /__/ /_/ / / / /
 / .___/\__,_/_/  /_/   \____/\__/____/  /_/   \___/\___/\____/_/ /_/ 
/_/                                                                   
    _            __        ____         
   (_)___  _____/ /_____ _/ / /__  _____
  / / __ \/ ___/ __/ __ `/ / / _ \/ ___/
 / / / / (__  ) /_/ /_/ / / /  __/ /    
/_/_/ /_/____/\__/\__,_/_/_/\___/_/     
                                        
                                        

   /.\                          
   |  \                  
   /   \                 
  //  /                  
  |/ /\__________________________________________________
 / /            
/ /     
\/ 
EOF


# sets up environment variables and terminal colors
red=$(tput setaf 1 2>/dev/null || true)
green=$(tput setaf 2 2>/dev/null || true)
white=$(tput setaf 7 2>/dev/null || true)
working_dir=$(cd -P -- "$(dirname -- "$0")" && pwd -P)
tools_dir=$working_dir/tools

# shellcheck source=install-common.sh
source "$working_dir/install-common.sh"
parse_install_args "$0" "$@"
require_root_unless_dry_run

# starts the install of parrot recon tools and prints status
echo "$green[+] Installing Tools Required For Parrot-Recon$white"

echo "$red[+] Installing Apt Packages For Parrot-Recon$white"
install_system_packages apt \
  nmap hydra nikto amass dirsearch ffuf sslyze sublist3r wpscan wafw00f \
  libxml-writer-perl golang-go lynx git curl dnsutils libpcap-dev seclists python3-venv python3-pip

run_common_tool_setup

echo "$green[+] WebDAV/results server ready: python3 $working_dir/webdav/serve_results.py$white"
print_install_summary

echo "$green[+] Script Done!"
echo "$green[+] You are Ready To Use Parrot-Recon!$white"
