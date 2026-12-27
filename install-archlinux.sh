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


# sets up enviornment variables and terminal colors 
red=`tput setaf 1`
green=`tput setaf 2`
white=`tput setaf 7`
working_dir=$(cd -P -- "$(dirname -- "$0")" && pwd -P)
tools_dir=$working_dir/tools

# makes sure the user is running as root 
if [ `whoami` != "root" ]
then
   echo "[!] This Script Needs To Be Run As Root User"
   exit 0
fi


# makes sure you have black arch installed if not it installs it 
if [ -f /etc/pacman.d/blackarch-mirrorlist ]
  then 
    echo "$green[+] You Are Good To Go No Need To Install The Black Arch Repos "
  else 
     curl -O https://blackarch.org/strap.sh 
     chmod +x strap.sh
     ./strap.sh
fi

# starts the install of parrot recon tools and prints status 
echo "$green[+] Installing Tools Required For Parrot-Recon$white"

echo "$red[+] Installing Pacman Packages For Parrot-Recon$white"
pacman -S --noconfirm --needed nmap hydra nikto amass dirsearch ffuf sslyze sublist3r wpscan wafw00f perl-xml-writer go lynx git curl bind libpcap seclists python python-pip

echo "$red[+] Installing Golang Tools For Parrot-Recon$white"
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/lukasikic/subzy@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/alterx/cmd/alterx@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/asnmap/cmd/asnmap@latest
go install -v github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/trufflesecurity/trufflehog/v3@latest
go install -v github.com/sensepost/gowitness@latest

# Copy Go binaries to /usr/local/bin so they work under sudo and override Python /usr/bin/httpx
go_bin_dir="$(go env GOPATH)/bin"
if [ -d "$go_bin_dir" ]; then
    install -m 0755 "$go_bin_dir/"* /usr/local/bin/
fi

# tools/ already ships its own go.mod - fetch its deps from inside it.
# ('go mod tidy' before 'go mod init' could never work, and running either from
#  the repo root left a stray go.mod that shadowed nothing useful.)
( cd "$tools_dir" && go mod download && go build -o /dev/null . )


# do not fuck with this it works dont mess with it parrot i swear
echo "$red[+] Cloning Git Repos For Parrot-Recon$white"
clone_or_update() {
  local url="$1"
  local dest="$2"
  if [ ! -d "$dest" ]; then
    git clone "$url" "$dest"
  else
    (cd "$dest" && git pull --ff-only || true)
  fi
}

clone_or_update https://github.com/Dionach/CMSmap    "$tools_dir/CMSmap"
clone_or_update https://github.com/mlcsec/headi      "$tools_dir/headi"
clone_or_update https://github.com/BountyStrike/Injectus "$tools_dir/Injectus"
clone_or_update https://github.com/chrispetrou/FDsploit  "$tools_dir/FDsploit"
clone_or_update https://github.com/0xInfection/XSRFProbe "$tools_dir/XSRFProbe"
clone_or_update https://github.com/ticarpi/jwt_tool.git  "$tools_dir/jwt_tool"


# create isolated Python venv so PEP 668 (externally-managed-environment) never fails
echo "$red[+] Setting up Python venv at $tools_dir/.venv$white"
python3 -m venv "$tools_dir/.venv"
"$tools_dir/.venv/bin/pip" install --upgrade pip
"$tools_dir/.venv/bin/pip" install cloud_enum


# functions to make sure the tools are in the right place for parrot recon 
echo "$red[+] Running Functions To Put Tools In The Right Directory$white"

cmsmap() {
  "$tools_dir/.venv/bin/pip" install "$tools_dir/CMSmap"
}

cmsmap

headi() {
  (
    cd "$tools_dir/headi" || return 1
    # the upstream repo ships no go.mod, so a bare 'go build main.go' fails under
    # module-aware go - initialise the module first, then build
    [ -f go.mod ] || go mod init headi
    go mod tidy
    go build -o headi main.go
    sudo cp headi /bin/headi
  )
}

headi

injectus() {
  "$tools_dir/.venv/bin/pip" install -r "$tools_dir/Injectus/requirements.txt"
  cp "$tools_dir/Injectus/"*.py "$tools_dir/"
}

injectus

fdsploit() {
  "$tools_dir/.venv/bin/pip" install -r "$tools_dir/FDsploit/requirements.txt"
}

fdsploit


xsrfprobe() {
  "$tools_dir/.venv/bin/pip" install "$tools_dir/XSRFProbe"
}

xsrfprobe

jwt_tool() {
  "$tools_dir/.venv/bin/pip" install -r "$tools_dir/jwt_tool/requirements.txt"
  cp "$tools_dir/jwt_tool/jwt_tool.py" "$tools_dir/"
}

jwt_tool


echo "$green[+] WebDAV/results server ready: python3 $working_dir/webdav/serve_results.py$white"



echo "$green[+] Script Done!"
echo "$green[+] You are Ready To Use Parrot-Recon!"
