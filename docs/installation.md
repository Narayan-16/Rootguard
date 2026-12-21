# Installation

## Linux

```bash
sudo apt update
sudo apt install -y python3 python3-venv git
git clone https://github.com/Narayan-16/Rootguard.git
cd Rootguard
git switch develop
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Windows

Install Git for Windows and Python 3.10+. In PowerShell:

```powershell
git clone https://github.com/Narayan-16/Rootguard.git
cd Rootguard
git switch develop
py -3 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
```

Windows is suitable for collaboration and unit tests, not live Linux process/kernel inspection. Use an isolated Linux VM for detection experiments.
