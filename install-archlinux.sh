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
tools_dir=$working_dir/tools/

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
pacman -S --noconfirm --needed nmap hydra nikto amass dirsearch ffuf sslyze sublist3r wpscan wafw00f perl-xml-writer go lynx git curl bind libpcap seclists

echo "$red[+] Installing Golang Tools For Parrot-Recon$white"
go install -v github.com/lukasikic/subzy@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest

# tools/ already ships its own go.mod - fetch its deps from inside it.
# ('go mod tidy' before 'go mod init' could never work, and running either from
#  the repo root left a stray go.mod that shadowed nothing useful.)
( cd $tools_dir && go mod download && go build -o /dev/null . )


# do not fuck with this it works dont mess with it parrot i swear
echo "$red[+] Cloning Git Repos For Parrot-Recon$white"
git clone https://github.com/Dionach/CMSmap $tools_dir/CMSmap
git clone https://github.com/mlcsec/headi   $tools_dir/headi
git clone https://github.com/BountyStrike/Injectus $tools_dir/Injectus
git clone https://github.com/chrispetrou/FDsploit  $tools_dir/FDsploit
git clone https://github.com/0xInfection/XSRFProbe $tools_dir/XSRFProbe
git clone https://github.com/ticarpi/jwt_tool.git  $tools_dir/jwt_tool


# functions to make sure the tools are in the right place for parrot recon 
echo "$red[+] Running Functions To Put Tools In The Right Directory$white"

cmsmap() {
  cd $tools_dir/CMSmap
  sudo python3 setup.py install
}

cmsmap

headi() {
  cd $tools_dir/headi/
  # the upstream repo ships no go.mod, so a bare 'go build main.go' fails under
  # module-aware go - initialise the module first, then build
  [ -f go.mod ] || go mod init headi
  go mod tidy
  go build -o headi main.go
  sudo cp headi /bin/headi
}

headi

injectus() {
  cd $tools_dir/Injectus/
  pip3 install -r requirements.txt
  cp *.py $tools_dir
}

injectus

fdsploit() {
  cd $tools_dir/FDsploit
  cp fdploit.py ../
  pip3 install -r requirements.txt
}

fdsploit


xsrfprobe() {
  cd $tools_dir/XSRFProbe
  sudo python3 setup.py install
}

xsrfprobe

jwt_tool() {
  echo "$red[!] JWT is not gonna be installed"

}

jwt_tool


# read -p "Enter Password for webdav access" pass
# read -e 

# needs to be set up properly
echo "$red[+] Setting up WebDAV portion"
echo "$red[!] Not Ready Yet Check Back Later"
#sudo cp webdav/wsgidav.service /etc/systemd/system/wsgidav.service



echo "$green[+] Script Done!"
echo "$green[+] You are Ready To Use Parrot-Recon!"
