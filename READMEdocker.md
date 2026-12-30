> **Config viewer on macOS / Windows:** the step by step installation (Docker Desktop or Colima / Docker Engine in WSL,
> then the viewer with one command) is [utils/develop/config-viewer/docs/0-installation.md](utils/develop/config-viewer/docs/0-installation.md).

Deploy PAN-OS-PHP with Docker
===========

```mermaid
graph TD
    
    
    BB[Install Docker Desktop] -->|reboot needed| BB1
    BB1[run Docker Desktop] -->|allow sharing local folders| CC1[which OS]
    
    
    CC1{Which OS you are running?} -->|MacOS| B1[open: Terminal]
    CC1{Which OS you are running?} -->|Windows| C1[check Docker]
    
    
    B1 --> Z1[navigate to the folder with your PAN-OS XML offline configuration using the CD command]
       
 
    
    C1{WSL correctly installed?} -->|yes| F2[open: PowerShell]
    C1{WSL correctly installed?} -->|no| C3[goto <a href='https://docs.microsoft.com/en-gb/windows/wsl/install-manual'>Windows WSL support link</a>]
    
   
    
    C3 --> C7[follow steps 2-5 on the support page]    
    C7 --> F2[open: PowerShell]

   
   
    F2 --> Z1[navigate to the folder with your PAN-OS XML offline configuration using the CD command]
    
    
    Z1 -->|TERMINAL| K1["docker run  --name panosphp --rm -v ${PWD}:/share -v ~/.panconfkeystore:/home/ubuntu/.panconfkeystore -it swaschkut/pan-os-php:latest"]
    Z1 -->|POWERSHELL| K1["docker run  --name panosphp --rm -v ${PWD}:/share -v ~/.panconfkeystore:/home/ubuntu/.panconfkeystore -it swaschkut/pan-os-php:latest"]
    
  
    
    K1 --> K3[Docker container instance start]
    K3 -->|type| R[pan-os-php version]
    
    R --> S[your files should be available in<br />/share<br />folder inside the Container]
```
Windows Docker WSL installation check
===
[<a href='https://docs.microsoft.com/en-gb/windows/wsl/install-manual'>Windows WSL support link</a>]

["<a href='https://docs.microsoft.com/en-gb/windows/wsl/install-manual#step-3---enable-virtual-machine-feature' target='_blank' rel='noopener noreferrer'>Step 3 - Enable Virtual Machine feature</a>"]

["<a href='https://docs.microsoft.com/en-gb/windows/wsl/install-manual#step-4---download-the-linux-kernel-update-package' target='_blank' rel='noopener noreferrer'>Step 4 - Download the Linux kernel update package</a>"]

["<a href='https://docs.microsoft.com/en-gb/windows/wsl/install-manual#step-5---set-wsl-2-as-your-default-version' target='_blank' rel='noopener noreferrer'>Step 5 - Set WSL 2 as your default version</a>"]


Installation without Docker Desktop
============
- MacOS:
  - https://dev.to/mochafreddo/running-docker-on-macos-without-docker-desktop-64o
    ```
    brew install docker
    brew install colima
    ```
  - if you also need homebrew:
    - https://docs.brew.sh/Installation
      ```
      /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
      ```
      - copy past the three comand at the end into your cli
- Windows:
  - https://dev.to/bowmanjd/install-docker-on-windows-wsl-without-docker-desktop-34m9


Update your Docker PAN-OS-PHP container
============
- Pull last docker image
```bash
docker pull swaschkut/pan-os-php:latest
```

- Navigate to offline XML directory
```bash
cd [/rootFolder/parentFolder/childFolder]
```

- Share the XML folder with docker and deploy container
```bash
  docker run --name panosphp --rm -v ${PWD}:/share -v ~/.panconfkeystore:/home/ubuntu/.panconfkeystore -it swaschkut/pan-os-php:latest
```


Start and re-enter your Docker Container without loosing PAN-OS API Key information
=============
- start container without automatically removing it after exit
```bash
  docker run --name panosphp -v ${PWD}:/share -v ~/.panconfkeystore:/home/ubuntu/.panconfkeystore -it swaschkut/pan-os-php:latest
```

- re-enter your panosphp Docker container
```bash
  docker exec -it panosphp bash
```


- files in the image: the code (`/tools/pan-os-php`) belongs to root, the user `ubuntu` reads and runs it, but can not change it. The few types that
  keep files in the installation itself (`type=maxmind-update`, `type=download-predefined` without `predefined-out=`, `type=software-download`,
  `type=software-preparation`, `type=license`, `type=protocoll-number-download`) say so and need `docker run --user root ...`
- results in `/share` have the rights the container gives them; `-e PANOSPHP_UMASK=077`: only their owner can read them


Docker build
============

The Dockerfiles use Ubuntu 26.04 or the PHP 8.5 image, pan-os-php needs PHP 8.5 (`docker/Dockerfile` is the one of the published image)

For a quick start please use [WIKI docker](https://github.com/swaschkut/pan-os-php/wiki/docker)


* **MacOS** : [run on MacOS terminal]
  ```bash
  cd [pan-os-php Root folder]
  docker build -t pan-os-php -f docker/Dockerfile .
  cd [go to the Folder you like to share with the Container]
  docker run --name panosphp --rm -v ${PWD}:/share -it pan-os-php
  ```

* **WINDOWS** : [run on Windows terminal]
  ```bash
  cd [pan-os-php Root folder]
  docker build -t pan-os-php -f docker/Dockerfile .
  cd [go to the Folder you like to share with the Container]
  docker run --name panosphp --rm -v "%CD%":/share -it pan-os-php
  ```

-----------------
Docker clean-up


To delete all containers including its volumes use,
```bash
docker rm -vf $(docker ps -aq)
```

To delete all the images,
```bash
docker rmi -f $(docker images -aq)
```
