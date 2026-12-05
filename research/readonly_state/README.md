# Disposable phone halftime observer

These laboratory tools are for an isolated, rooted Android test guest. They
are not part of the PeerLink app and do not enable access on a user's phone.

`peerlink-readonly-state.c` samples a small set of match phase, restart,
frame, and demo-manager fields from a selected process at 100 ms intervals.
It also samples the previously identified completion byte and transition
substate, so a stall while waiting for completion can be distinguished from
a later stall in that transition. It also samples the settings-exchange task
and its ready state for comparison before kickoff. It records selected mode
and queue fields needed to inspect the later restart wait. It opens `/proc/PID/mem`
read-only, checks the exact supported engine build,
does not attach a debugger, and never writes into the target process. Failed
or unavailable reads are reported as unavailable. Samples can miss shorter
transitions and do not represent complete game state. Use `--selftest` to
check its local memory reader before use.

The optional `peerlink_clock_ocr.py` and `peerlink_clock_controls.py` operate
only the test phone's screen to avoid the game's inactivity check. Movement
requires a recognized game clock and a recent bot play sample, pauses on a
detected goal, and stops at 38 minutes, halftime, or a recorded failure. The
OCR fails closed when the screen is not recognized. It has been checked
against several saved screenshots; the automation is a test fixture, not a
guarantee against game-side inactivity or repeated-input detection.

Keep real match recordings, account data, screenshots, and cryptographic keys
out of this public repository.
