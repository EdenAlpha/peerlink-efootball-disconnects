#!/usr/bin/python3
"""Navigate only the three pre-match screens on the disposable test phone."""
import io
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from PIL import Image

ADB = ['adb', '-s', '127.0.0.1:15557']
WORK = Path('/tmp/peerlink-1120-review/fast-setup')

def label_from(image):
    if image.size != (640, 360):
        return '', False
    image = image.convert('RGB')
    r, g, b = image.getpixel((500, 340))
    blue = b > 170 and g > 80 and r < 80
    crop = image.crop((480, 318, 630, 360)).resize((600, 168))
    buf = io.BytesIO()
    crop.save(buf, format='PNG')
    result = subprocess.run(['tesseract', 'stdin', 'stdout', '--psm', '7'],
                            input=buf.getvalue(), capture_output=True, timeout=6, check=True)
    return result.stdout.decode('utf-8', errors='replace').lower(), blue

def detected(image, expected):
    label, blue = label_from(image)
    pattern = r'\bnext\b' if expected == 'next' else r'\bto\s*match\b'
    return blue and re.search(pattern, label) is not None

def enter_detected(image):
    if image.size != (640, 360):
        return False
    image = image.convert('RGB')
    r, g, b = image.getpixel((160, 310))
    if not (r > 150 and g > 180 and b > 200):
        return False
    crop = image.crop((145, 295, 495, 342))
    mask = Image.new('L', crop.size, 255)
    mask.putdata([0 if b > r * 1.15 and r < 150 else 255 for r, g, b in crop.getdata()])
    buf = io.BytesIO()
    mask.resize((1050, 141)).save(buf, format='PNG')
    result = subprocess.run(['tesseract', 'stdin', 'stdout', '--psm', '7'],
                            input=buf.getvalue(), capture_output=True, timeout=6, check=True)
    return re.search(r'\benter\b', result.stdout.decode('utf-8', errors='replace'), re.I) is not None

def stamp(message):
    now = datetime.now(timezone.utc).isoformat(timespec='milliseconds')
    print(f'{now} {message}', flush=True)

def tap(x, y):
    subprocess.run(ADB + ['shell', 'input', 'swipe', str(x), str(y), str(x), str(y), '100'],
                   timeout=6, check=True, stdout=subprocess.DEVNULL)

def main():
    WORK.mkdir(parents=True, exist_ok=True)
    capture = subprocess.run(ADB + ['exec-out', 'screencap', '-p'],
                             capture_output=True, timeout=6, check=True)
    image = Image.open(io.BytesIO(capture.stdout))
    if not enter_detected(image):
        stamp('room result not recognized; no taps')
        return 1
    image.save(WORK / 'room_result.png')
    stamp('enter room')
    tap(320, 319)
    stages = [('room_to_match', 'match'), ('general_next', 'next'), ('plan_to_match', 'match')]
    end = time.monotonic() + 80
    for stage, expected in stages:
        while time.monotonic() < end:
            try:
                capture = subprocess.run(ADB + ['exec-out', 'screencap', '-p'],
                                         capture_output=True, timeout=6, check=True)
                image = Image.open(io.BytesIO(capture.stdout))
                if detected(image, expected):
                    image.save(WORK / f'{stage}.png')
                    stamp(f'{stage}: tap')
                    tap(555, 339)
                    break
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                stamp(f'{stage}: observation skipped ({type(error).__name__})')
            time.sleep(0.5)
        else:
            stamp(f'{stage}: timed out; no more taps')
            return 1
    stamp('setup navigation finished; no further taps')
    return 0

if __name__ == '__main__':
    sys.exit(main())
