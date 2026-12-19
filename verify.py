"""Rebuild and compare all offline samples with exact input hashes, no writes."""
from pathlib import Path
import os
import subprocess
import sys
from hashlib import sha256

def run(*arguments):
    subprocess.run([sys.executable,"-E","-B","-X","utf8",*arguments],check=True)

def find(key,pattern):
    if key in os.environ:
        return Path(os.environ[key]).resolve(strict=True)
    found=list((Path.home()/"Downloads").glob("*/"+pattern))
    if len(found)!=1:
        raise ValueError(f"Set {key} to the exact original file; {len(found)} matching files")
    return found[0]

if __name__=="__main__":
    os.chdir(Path(__file__).resolve().parent)
    v=find("VIPER_V2_STOCK","ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe")
    d=find("DAV4_STOCK","DeathAdderV4Pro_00BF00BE_FirmwareUpdater_v1.21.00_r1.exe")
    os.environ.update(VIPER_V2_STOCK=str(v),DAV4_STOCK=str(d))
    for folder in ("v2","dav4"):
        run("-m","unittest","discover","-s",folder,"-v")
    run("integration.py")
    if "--full" in sys.argv:
        run("sweep.py",str(v),str(d))
    for row in Path("SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        digest,name=row.split("  ",1)
        item=Path(name).resolve()
        if not item.is_relative_to(Path.cwd()) or sha256(item.read_bytes()).hexdigest()!=digest:
            raise ValueError("delivery mismatch: "+name)
    print("PASS delivery SHA-256; no device access")
