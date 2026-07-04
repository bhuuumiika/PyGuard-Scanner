# PyGuard Scanner

A lightweight Python-based malware scanner that detects malicious files using both local hash signatures and VirusTotal integration.

## Features

- Scan individual files
- Scan entire folders recursively
- Generate MD5 and SHA-256 hashes
- Local malware signature detection
- VirusTotal API integration
- Automatic quarantine for detected files
- Logging of scan results
- Environment-variable based API key management

## Technologies

- Python 3
- hashlib
- requests
- python-dotenv
- JSON
- VirusTotal API

## Project Structure

scanner.py
Main scanning engine

signatures.json
Local malware database

quarantine/
Stores infected files

testfiles/
Sample files for testing

## Installation

Clone the repository

git clone https://github.com/bhuuumiika/PyGuard-Scanner.git

Install dependencies

pip install -r requirements.txt

Create your environment file

cp .env.example .env

Add your VirusTotal API key.

## Usage

Scan a file

python scanner.py file.txt

Scan a folder

python scanner.py myfolder/

Dry run

python scanner.py myfolder --dry-run

## Detection Workflow

File
↓

Generate MD5 + SHA256
↓

Check Local Signature Database
↓

If not found

Query VirusTotal API

↓

If malicious

Move to Quarantine

↓

Write Logs

## Future Improvements

- GUI using Tkinter or PyQt
- Real-time file monitoring
- Multithreaded scanning
- YARA rule support
- Automatic signature updates
- Scan scheduling

## Disclaimer

This project is built for educational and portfolio purposes. It is not intended to replace enterprise antivirus software.