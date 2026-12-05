#!/usr/bin/python3
"""Read only the visible match clock; blank means no safe recognition."""
import io
import re
import subprocess
import sys
from PIL import Image

def read_clock(path):
    try:
        image = Image.open(path).convert('RGB')
        if image.size != (640, 360):
            return None
        box = image.crop((139, 7, 179, 25))
        pixels = list(box.getdata())
        yellow = sum(r > 160 and g > 150 and b < 100 for r, g, b in pixels)
        if yellow < len(pixels) * 0.45:
            return None
        image = box.convert('L').resize((800, 360)).point(lambda p: 0 if p < 125 else 255)
        buf = io.BytesIO()
        image.save(buf, format='PNG')
        result = subprocess.run(
            ['tesseract', 'stdin', 'stdout', '--psm', '7', '-c', 'tessedit_char_whitelist=0123456789:'],
            input=buf.getvalue(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=3, check=False)
        text = result.stdout.decode('ascii', errors='ignore').strip()
        if not re.fullmatch(r'\d{1,2}:[0-5]\d', text):
            return None
        minutes, seconds = map(int, text.split(':'))
        return (minutes, seconds) if minutes <= 90 else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None

if __name__ == '__main__':
    clock = read_clock(sys.argv[1])
    if clock is not None:
        print(f'{clock[0]}:{clock[1]:02d}')
