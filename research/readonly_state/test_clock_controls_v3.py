import unittest

from peerlink_clock_controls_v3 import ClockGate


class ClockGateTest(unittest.TestCase):
    def test_initial_readings_must_be_consistent(self):
        gate = ClockGate()
        self.assertFalse(gate.accept((2, 0), 500, 1))
        self.assertFalse(gate.accept((2, 5), 500, 2))
        self.assertTrue(gate.accept((2, 10), 500, 3))

    def test_controls_are_disabled_around_halftime(self):
        gate = ClockGate()
        gate.latest, gate.last_seen_at = 2275, 100
        self.assertTrue(gate.accept((37, 56), 5000, 101))
        self.assertFalse(gate.accept((38, 0), 5000, 103))
        self.assertFalse(gate.finished)
        self.assertFalse(gate.accept((45, 30), 6000, 150))
        self.assertTrue(gate.accept((46, 0), 6000, 153))
        self.assertFalse(gate.accept((83, 0), 9000, 300))
        self.assertTrue(gate.finished)

    def test_missing_or_implausible_clock_never_enables_control(self):
        gate = ClockGate()
        self.assertFalse(gate.accept(None, 500, 1))
        self.assertFalse(gate.accept((60, 0), 1, 1))
        self.assertFalse(gate.accept((60, 0), 500, 1))


if __name__ == "__main__":
    unittest.main()
