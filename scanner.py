import hashlib
import json
import shutil
import argparse
import os
import logging
import requests
from dotenv import load_dotenv



load_dotenv()
VT_API_KEY = os.getenv("VT_API_KEY")



def get_file_hashes(filepath):
    """
    Compute both MD5 and SHA-256 hashes of a file's contents in a single pass.
    Returns a dict: {"md5": ..., "sha256": ...} or None if the file can't be read.
    """
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()

    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                md5.update(chunk)
                sha256.update(chunk)
        return {
            "md5": md5.hexdigest(),
            "sha256": sha256.hexdigest()
        }
    except (IOError, OSError) as e:
        logging.error(f"Could not read {filepath}: {e}")
        return None
    


def load_signatures(sig_file="signatures.json"):
    """Load the malware signature database from a JSON file."""
    try:
        with open(sig_file, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        logging.error(f"Signature file {sig_file} not found.")
        return {}
    except json.JSONDecodeError:
        logging.error(f"Signature file {sig_file} is malformed.")
        return {}
    


def scan_folder(folder_path, signatures, quarantine_folder="quarantine", dry_run=False):
    flagged_files = []
    md5_index, sha256_index = build_hash_indexes(signatures)

    for current_dir, sub_dir, filenames in os.walk(folder_path):
        for filename in filenames:
            full_path = os.path.join(current_dir, filename)

            hashes = get_file_hashes(full_path)
            if hashes is None:
                continue

            malware_name = md5_index.get(hashes["md5"]) or sha256_index.get(hashes["sha256"])

            if malware_name:
                logging.warning(f"LOCAL MATCH: {full_path} -> {malware_name}")

                if dry_run:
                    quarantined_path = None
                else:
                    quarantined_path = quarantine_file(full_path, quarantine_folder)

                flagged_files.append((full_path, malware_name, quarantined_path))
            else:
                vt_result = check_virustotal(hashes["sha256"])
                if vt_result and vt_result > 0:
                    malware_name = f"VirusTotal ({vt_result} engines flagged)"
                    logging.warning(f"VIRUSTOTAL FLAGGED: {full_path} -> {malware_name}")

                    if dry_run:
                        quarantined_path = None
                    else:
                        quarantined_path = quarantine_file(full_path, quarantine_folder)

                    flagged_files.append((full_path, malware_name, quarantined_path))
                else:
                    logging.info(f"Clean: {full_path}")
    return flagged_files


def quarantine_file(filepath, quarantine_folder="quarantine"):
    """
    Move a flagged file into the quarantine folder.
    Returns the new path, or None if it failed.
    """
    if not os.path.exists(quarantine_folder):
        os.makedirs(quarantine_folder)  # create it if it doesn't exist

    filename = os.path.basename(filepath)  # just "fake_virus.txt", not the full path
    destination = os.path.join(quarantine_folder, filename)

    try:
        shutil.move(filepath, destination)
        logging.warning(f"QUARANTINED: {filepath} -> {destination}")
        return destination
    except (IOError, OSError) as e:
        logging.error(f"Could not quarantine {filepath}: {e}")
        return None
    



logging.basicConfig(
    filename="scan_log.txt",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)
console = logging.StreamHandler()
console.setLevel(logging.INFO)
logging.getLogger().addHandler(console)





def build_hash_indexes(signatures):
    """
    Convert the nested signatures dict into two fast lookup dicts:
    one keyed by MD5, one keyed by SHA-256.
    """
    md5_index = {}
    sha256_index = {}

    for entry_id, entry_data in signatures.items():
        if "md5" in entry_data:
            md5_index[entry_data["md5"]] = entry_data["name"]
        if "sha256" in entry_data:
            sha256_index[entry_data["sha256"]] = entry_data["name"]

    return md5_index, sha256_index



def check_virustotal(file_hash):
    """
    Check a file hash against VirusTotal's database.
    Returns the number of engines that flagged it as malicious, or None on failure.
    """
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}

    try:
        response = requests.get(url, headers=headers)

        if response.status_code == 200:
            data = response.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]
            malicious_count = stats["malicious"]
            return malicious_count
        elif response.status_code == 404:
            return 0  # hash not found in VT database = likely unknown/clean
        else:
            print(f"VirusTotal API error: {response.status_code}")
            return None

    except requests.RequestException as e:
        print(f"Could not reach VirusTotal: {e}")
        return None



if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Basic Antivirus Simulation - Signature Scanner")
    parser.add_argument("folder", help="Folder to scan")
    parser.add_argument("--sigs", default="signatures.json", help="Path to signatures file (default: signatures.json)")
    parser.add_argument("--quarantine-dir", default="quarantine", help="Quarantine folder (default: quarantine)")
    parser.add_argument("--dry-run", action="store_true", help="Detect but don't move flagged files")

    args = parser.parse_args()

    signatures = load_signatures(args.sigs)
    flagged = scan_folder(args.folder, signatures, quarantine_folder=args.quarantine_dir, dry_run=args.dry_run)

    print("\n--- Scan Summary ---")
    print(f"Total flagged files: {len(flagged)}")
    for path, name, new_path in flagged:
        status = new_path if new_path else "(dry-run, not moved)"
        print(f" - {path}: {name} -> {status}")