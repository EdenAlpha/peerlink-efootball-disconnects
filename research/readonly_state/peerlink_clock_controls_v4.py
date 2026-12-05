#!/usr/bin/python3
"""Disposable test-phone controls; never advance menus or the halftime screen."""
import os
import random
import re
import subprocess
import tempfile
import time
from pathlib import Path
from peerlink_clock_ocr import read_clock

ADB = ['adb', '-s', '127.0.0.1:15557']
EVENTS = ('BOT_PLAY_STATE', 'BOT_GOAL_INPUT', 'BOT_HALFTIME_MENU', 'FIRST_NATIVE_FAILURE')

class ClockGate:
    def __init__(self):
        self.latest = None
        self.last_seen_at = None
        self.candidate = None
        self.candidate_at = None
        self.candidate_count = 0
        self.finished = False

    def accept(self, reading, frame, now=None):
        if reading is None or self.finished or frame < 30:
            return False
        minutes, seconds = reading
        current = minutes * 60 + seconds
        # A loose bound from this test engine's recorded frame/clock pairs.
        # Rejected reads merely suppress controls; they never move the game.
        if current > frame * 0.75 + 90:
            return False
        when = time.monotonic() if now is None else now
        if self.latest is None:
            if self.candidate is None:
                self.candidate, self.candidate_at = current, when
                self.candidate_count = 1
                return False
            elapsed = max(0.0, when - self.candidate_at)
            if current < self.candidate - 5 or current > self.candidate + max(30.0, elapsed * 20.0 + 10.0):
                self.candidate, self.candidate_at = current, when
                self.candidate_count = 1
                return False
            self.candidate, self.candidate_at = current, when
            self.candidate_count += 1
            if self.candidate_count < 3:
                return False
            self.latest, self.last_seen_at = current, when
        if self.latest is not None and current < self.latest - 5:
            return False
        if self.latest is not None:
            elapsed = max(0.0, when - self.last_seen_at)
            if current > self.latest + max(30.0, elapsed * 20.0 + 10.0):
                return False
        self.latest = max(current, self.latest or 0)
        self.last_seen_at = when
        if self.latest >= 83 * 60:
            self.finished = True
            return False
        return 60 <= self.latest < 38 * 60 or 46 * 60 <= self.latest < 83 * 60

def adb(*args, timeout=8):
    return subprocess.run(ADB + list(args), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout, check=True).stdout

def tail_events():
    command = ('run-as com.peerlink.app.enginetest sh -c '
        '"f=\\$(ls -t files/engine-events/*.log | head -1); tail -200 \\\"\\$f\\\""')
    text = adb('shell', command).decode('utf-8', errors='replace')
    return [line for line in text.splitlines() if any(x in line for x in EVENTS)]

def timestamp(line):
    match = re.search(r'\btimeMs=(\d+)', line)
    return int(match.group(1)) if match else 0

def frame_of(line):
    match = re.search(r'\bBOT_PLAY_STATE frame=(\d+)', line)
    return int(match.group(1)) if match else 0

def goal_pause_step(paused, confirmations, playing_and_clock_advanced, goal_age_ms):
    if not paused:
        return False, 0
    confirmations = confirmations + 1 if playing_and_clock_advanced else 0
    if confirmations >= 3 and goal_age_ms >= 15000:
        return False, 0
    return True, confirmations

def main():
    os.umask(0o077)
    gate = ClockGate()
    rng = random.Random()
    last_goal = 0
    paused = False
    resumed_clock_checks = 0
    last_move = 0.0
    last_status = 0.0
    next_move_after = 5.0
    started = time.monotonic()
    shot = Path(tempfile.gettempdir()) / 'peerlink-clock-control-screen.png'
    while time.monotonic() - started < 1200:
        try:
            shot.write_bytes(adb('exec-out', 'screencap', '-p'))
            reading = read_clock(shot)
            lines = tail_events()
            if any('FIRST_NATIVE_FAILURE' in line for line in lines):
                print('Stopped on match failure.', flush=True)
                return
            goal_events = [line for line in lines if 'BOT_GOAL_INPUT' in line]
            if goal_events and timestamp(goal_events[-1]) > last_goal:
                goal = goal_events[-1]
                last_goal = timestamp(goal)
                if 'paused=true' in goal:
                    paused = True
                    resumed_clock_checks = 0
                if 'paused=false' in goal:
                    paused = False
                    resumed_clock_checks = 0
            states = [line for line in lines if 'BOT_PLAY_STATE' in line]
            state = states[-1] if states else ''
            age = int(time.time() * 1000) - timestamp(state)
            frame = frame_of(state)
            previous_clock = gate.latest
            eligible = gate.accept(reading, frame if 0 <= age <= 4000 else 0)
            clock_advanced = previous_clock is not None and gate.latest is not None and gate.latest > previous_clock
            if time.monotonic() - last_status >= 20:
                print(f'Control status clock={reading} frame={frame} ageMs={age} paused={paused} eligible={eligible} advancing={clock_advanced}', flush=True)
                last_status = time.monotonic()
            if gate.finished:
                print(f'Stopped safely at visible game clock {reading[0]}:{reading[1]:02d}.', flush=True)
                return
            # Some goal sequences never emit paused=false. Only rearm after
            # the visible clock advances three times and 15 s have elapsed
            # since the goal event. No controls run during the celebration.
            if paused:
                still_paused, resumed_clock_checks = goal_pause_step(
                    paused, resumed_clock_checks,
                    eligible and clock_advanced and frame >= 30 and 0 <= age <= 4000,
                    int(time.time() * 1000) - last_goal)
                if not still_paused:
                    print('Rearmed after the visible match clock resumed.', flush=True)
                paused = still_paused
            if (eligible and clock_advanced and not paused and frame >= 30 and 0 <= age <= 4000 and
                    time.monotonic() - last_move >= next_move_after):
                start_x, start_y = 80, 270
                end_x = rng.choice([55, 65, 95, 110, 120])
                end_y = rng.choice([245, 255, 275, 290])
                duration = rng.randint(230, 420)
                adb('shell', 'input', 'swipe', str(start_x), str(start_y), str(end_x), str(end_y), str(duration))
                print(f'Movement during active play at {reading[0]}:{reading[1]:02d}, frame {frame}.', flush=True)
                last_move = time.monotonic()
                next_move_after = rng.uniform(10.0, 15.0)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f'Control check skipped: {type(error).__name__}', flush=True)
        time.sleep(2)
    print('Control time limit reached.', flush=True)

if __name__ == '__main__':
    main()
