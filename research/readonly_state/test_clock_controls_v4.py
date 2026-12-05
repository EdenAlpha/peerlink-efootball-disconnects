import unittest

from peerlink_clock_controls_v4 import ClockGate, goal_pause_step


class TestGoalSafeControls(unittest.TestCase):
    def test_goal_stays_paused_until_clock_resumes_and_wait_is_over(self):
        paused, checks = True, 0
        for age in (4000, 8000, 12000):
            paused, checks = goal_pause_step(paused, checks, True, age)
        self.assertTrue(paused)
        paused, checks = goal_pause_step(paused, checks, False, 16000)
        self.assertEqual((True, 0), (paused, checks))
        for age in (17000, 18000, 19000):
            paused, checks = goal_pause_step(paused, checks, True, age)
        self.assertEqual((False, 0), (paused, checks))

    def test_second_half_gate_disables_halftime_and_late_game(self):
        gate = ClockGate()
        self.assertFalse(gate.accept((47, 0), 6000, 0))
        self.assertFalse(gate.accept((47, 5), 6010, 1))
        self.assertTrue(gate.accept((47, 10), 6020, 2))
        self.assertFalse(gate.accept((45, 0), 6020, 3))
        gate.latest = 82 * 60 + 59
        gate.last_seen_at = 4
        self.assertFalse(gate.accept((83, 0), 11000, 5))
        self.assertTrue(gate.finished)


if __name__ == '__main__':
    unittest.main()
