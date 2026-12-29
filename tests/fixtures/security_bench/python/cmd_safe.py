import os
import subprocess


def thumbnail(path):
    subprocess.run(["convert", path, "-resize", "128x128", "out.png"], check=True)


def listing():
    return os.system("ls -la")
