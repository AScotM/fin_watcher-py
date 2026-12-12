import unittest
import socket
import dataclasses
import main

class Tests(unittest.TestCase):
    def record(self):
        return main.ProcReader.parse_line('0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 123', socket.AF_INET)
    def snapshot(self, records, t, errors=None):
        return main.Snapshot(records, 'test', t, errors or [])
    def test_baseline(self):
        tracker, metrics = main.ConnectionTracker(), main.Metrics()
        first = metrics.add(tracker.update(self.snapshot([self.record()], 1)))
        self.assertIsNone(first['appearance_rate_per_second'])
        second = metrics.add(tracker.update(self.snapshot([self.record()], 2)))
        self.assertEqual(second['appearance_rate_per_second'], 0)
    def test_disappearance(self):
        tracker = main.ConnectionTracker()
        tracker.update(self.snapshot([self.record()], 1))
        self.assertEqual(len(tracker.update(self.snapshot([], 2, ['error']), False).active), 1)
        self.assertEqual(len(tracker.update(self.snapshot([], 3)).disappeared), 1)
    def test_eviction(self):
        tracker = main.ConnectionTracker(max_tracked=1)
        r = self.record()
        self.assertEqual(tracker.update(self.snapshot([r, dataclasses.replace(r, inode=456)], 1)).evicted, 1)
    def test_kernel(self):
        self.assertEqual(main.KernelStats.paired('Tcp: ActiveOpens CurrEstab\nTcp: 12 3')['Tcp']['ActiveOpens'], 12)
    def test_archive_limit(self):
        self.assertEqual(main.load_arguments(['--once','--archive-max-bytes','10485760']).archive_max_bytes, 10485760)
    def test_terminal(self):
        self.assertEqual(main.terminal_safe('a\x1bb'), 'a?b')
    def test_transition(self):
        tracker = main.ConnectionTracker()
        r = self.record()
        tracker.update(self.snapshot([r], 1))
        self.assertEqual(len(tracker.update(self.snapshot([dataclasses.replace(r,state='CLOSE_WAIT')], 2)).changed), 1)

if __name__ == '__main__':
    unittest.main()
