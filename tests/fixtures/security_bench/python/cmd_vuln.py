import os
import subprocess


def thumbnail(path):
    subprocess.run(f"convert {path} -resize 128x128 out.png", shell=True)


def ping(host):
    return os.system("ping -c 1 " + host)
