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

# makes sure you have black arch installed if not it installs it
if [ -f /etc/pacman.d/blackarch-mirrorlist ]; then
  record_already "repo:blackarch"
else
  if [ "$DRY_RUN" -eq 1 ]; then
    record_installed "repo:blackarch"
  else
    curl -O https://blackarch.org/strap.sh && chmod +x strap.sh && ./strap.sh && record_installed "repo:blackarch" || record_failed "repo:blackarch"
  fi
fi

# starts the install of parrot recon tools and prints status
echo "$green[+] Installing Tools Required For Parrot-Recon$white"

echo "$red[+] Installing Pacman Packages For Parrot-Recon$white"
install_system_packages pacman \
  nmap hydra nikto amass dirsearch ffuf sslyze sublist3r wpscan wafw00f \
  perl-xml-writer go lynx git curl bind libpcap seclists python python-pip

run_common_tool_setup

echo "$green[+] WebDAV/results server ready: python3 $working_dir/webdav/serve_results.py$white"
print_install_summary

echo "$green[+] Script Done!"
echo "$green[+] You are Ready To Use Parrot-Recon!$white"
