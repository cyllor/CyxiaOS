import unittest

from verify_v020_g1_file_budget import CAPACITY, HEADER, ROW, WINDOW_CAPACITY, WINDOW_HEADER, WINDOW_ROW, replay


def evidence(rows, owner_limit=12_000_000, omitted=0):
    header = HEADER.pack(2, 100_000_000, 90_000_000, owner_limit, 3, 12, len(rows), omitted)
    return header + b"".join(ROW.pack(*row) for row in rows) + bytes((CAPACITY - len(rows)) * ROW.size)


def sustained():
    rows = []
    for i in range(CAPACITY):
        actor, generation = (12, 7) if i % 2 == 0 else (259, 2)
        now = 100_000_000 + i * 40_000
        rows.append((i + 1, actor, generation, 1, now, now + 20_000, 2_000_000, 5_000, 1))
    first = (1, 1, 128, 64, 64, 320_000, 320_000, 0, 0, 2_315_000, 2_315_000, 2_635_000, 0, 0, 0, 0, 0)
    with_reads = (2, 129, 132, 2, 2, 100, 100, 0, 0, 2050, 2050, 2150, 1, 1, 1, 1, 0)
    next_read = (3, 133, 136, *with_reads[3:])
    open_window = (4, 137, 138, 1, 1, 50, 50, 0, 0, 2000, 2000, 2050, 0, 0, 0, 0, 0)
    header = [276, 2, 7, 3, 0, 0, 69, 69, 138, 401_000_000, 2, 2, 2, 2, 1, 0]
    return evidence(rows, omitted=10), header, [first, with_reads, next_read], open_window


def summary(header, closed, open_window):
    return (WINDOW_HEADER.pack(*header) + b"".join(WINDOW_ROW.pack(*row) for row in closed)
            + bytes((WINDOW_CAPACITY - len(closed)) * WINDOW_ROW.size) + WINDOW_ROW.pack(*open_window))


class FileOwnerBudget(unittest.TestCase):
    def test_charges_both_windows_when_the_scheduler_carries_completion(self):
        rows = [(4, 12, 7, 1, 199_000_000, 200_700_000, 2_000_000, 1_100_000, 1),
                (6, 259, 2, 2, 200_700_000, 201_000_000, 2_000_000, 300_000, 1),
                (9, 12, 7, 2, 201_000_000, 202_000_000, 2_000_000, 500_000, 1)]
        report = replay(evidence(rows), 2, 7, 12_000_000)
        self.assertEqual(report['measured_cpu_ns'], [1_600_000, 300_000])
        self.assertEqual(report['peak_owner_window_ns'], 1_600_000)
        self.assertEqual(report['peak_core_window_ns'], 1_900_000)

    def test_rejects_unsettled_or_excess_reservation_and_wrong_generation(self):
        peer = (2, 259, 2, 1, 100_000_000, 101_000_000, 2_000_000, 200_000, 1)
        owner = (3, 12, 7, 1, 101_000_000, 102_000_000, 2_000_000, 1_500_000, 1)
        replay(evidence([peer, owner]), 2, 7, 12_000_000)
        with self.assertRaisesRegex(ValueError, 'settlement'):
            replay(evidence([peer, (*owner[:-1], 0)]), 2, 7, 12_000_000)
        with self.assertRaisesRegex(ValueError, 'stale generation'):
            replay(evidence([peer, owner]), 2, 8, 12_000_000)
        excessive = (4, 12, 7, 1, 102_000_000, 105_000_000, 2_000_000, 400_000, 1)
        with self.assertRaisesRegex(ValueError, 'available window credit'):
            replay(evidence([peer, owner, excessive], owner_limit=3_000_000), 2, 7, 3_000_000)

    def test_closes_two_active_read_windows_after_exact_prefix_fills(self):
        prefix, header, closed, active = sustained()
        report = replay(prefix, 2, 7, 12_000_000, summary(header, closed, active), 2, (2, 2, 2, 2))
        self.assertEqual(report["rows_omitted"], 10)
        windows = report["whole_windows"]
        self.assertEqual(windows["closed_windows_omitted"], 0)
        self.assertEqual(windows["lifetime_settled_turns"], [69, 69])
        self.assertEqual(windows["authorized_read_windows"], [2, 3])

    def test_rejects_late_observation_error_prefix_mismatch_and_straddle(self):
        prefix, header, closed, active = sustained()
        interrupted = header.copy()
        interrupted[0] -= 1
        failed = header.copy()
        failed[5] = 1
        fabricated = [(*closed[0][:5], closed[0][5] + 1, *closed[0][6:]), *closed[1:]]
        uncertain = [closed[0], (*closed[1][:-1], 1), closed[2]]
        for changed, rows, message in (
            (interrupted, closed, "unsealed"),
            (failed, closed, "observation failed"),
            (header, fabricated, "disagree with exact"),
            (header, uncertain, "insufficient whole windows"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                replay(prefix, 2, 7, 12_000_000, summary(changed, rows, active), 2)

    def test_reports_omitted_closed_windows_separately_from_exact_rows(self):
        prefix, header, closed, active = sustained()
        retained = list(ROW.iter_unpack(prefix[HEADER.size:]))
        for window in range(4, WINDOW_CAPACITY + 1):
            first = 137 + 2 * (window - 4)
            closed.append((window, first, first + 1, *active[3:]))
        active = (18, 165, 166, *active[3:])
        header = [332, 2, 7, 16, 1, 0, 83, 83, 166, 1_801_000_000, 2, 2, 2, 2, 1, 0]
        prefix = evidence(retained, omitted=38)
        record = replay(prefix, 2, 7, 12_000_000, summary(header, closed, active), 2)
        self.assertEqual(record["rows_omitted"], 38)
        self.assertEqual(record["whole_windows"]["closed_windows_omitted"], 1)
        header[4] = 2
        with self.assertRaisesRegex(ValueError, "omission count"):
            replay(prefix, 2, 7, 12_000_000, summary(header, closed, active), 2)

    def test_exact_prefix_binds_peer_identity_and_window_endpoints(self):
        # Two actual B3 identities; sequence gaps are legitimate because
        # other cores can consume scheduler sequence numbers.
        owner = (4, 12, 7, 1, 100_000_000, 100_020_000, 2_000_000, 5_000, 1)
        peer = (9, 259, 2, 1, 100_040_000, 100_060_000, 2_000_000, 5_000, 1)
        header = [4, 2, 7, 0, 0, 0, 1, 1, 9, peer[5], 0, 0, 0, 0, 1, 0]
        row = (1, 4, 9, 1, 1, 5_000, 5_000, 0, 0,
               2_000_000, 2_000_000, 2_005_000, 0, 0, 0, 0, 0)
        replay(evidence([owner, peer]), 2, 7, 12_000_000,
               summary(header, [], row))
        cases = []
        for field, value in ((1, 260), (2, 1), (2, 3)):
            bad_peer = list(peer)
            bad_peer[field] = value
            cases.append((f"peer field {field}={value}", bad_peer, header, row))
        late_finish = header.copy()
        late_finish[9] += 1_000
        cases.append(("incorrect finish", peer, late_finish, row))
        late_seq = header.copy()
        late_seq[8] += 1
        cases.append(("incorrect final sequence", peer, late_seq,
                      (*row[:2], 10, *row[3:])))
        cases.append(("incorrect first sequence", peer, header,
                      (row[0], 5, *row[2:])))
        for name, changed_peer, changed_header, changed_row in cases:
            with self.subTest(name=name), self.assertRaises(ValueError):
                replay(evidence([owner, changed_peer]), 2, 7, 12_000_000,
                       summary(changed_header, [], changed_row))

    def test_truncated_prefix_requires_monotonic_lifetime_and_exact_first(self):
        prefix, header, closed, active = sustained()
        bad_closed = [(closed[0][0], 2, *closed[0][2:]), *closed[1:]]
        with self.subTest("closed prefix first"), self.assertRaises(ValueError):
            replay(prefix, 2, 7, 12_000_000, summary(header, bad_closed, active))
        # Non-zero omitted rows do not authorize earlier final sequence/time.
        raw_rows = list(ROW.iter_unpack(prefix[HEADER.size:]))
        # Two further dispatches are omitted in the same open window.
        # Their lifetime cannot end before the last captured dispatch.
        p = evidence(raw_rows, omitted=2)
        h = [260, 2, 7, 0, 0, 0, 65, 65, 130, raw_rows[-1][5] + 80_000,
             0, 0, 0, 0, 1, 0]
        r = (1, 1, 130, 65, 65, 325_000, 325_000, 0, 0,
             2_320_000, 2_320_000, 2_645_000, 0, 0, 0, 0, 0)
        replay(p, 2, 7, 12_000_000, summary(h, [], r))
        h[9] = raw_rows[-1][5] - 1
        with self.subTest("backward lifetime time"), self.assertRaises(ValueError):
            replay(p, 2, 7, 12_000_000, summary(h, [], r))

    def test_full_prefix_cross_window_carry_without_new_dispatch(self):
        rows = [(4, 259, 2, 1, 198_000_000, 199_000_000, 2_000_000, 100_000, 1),
                (9, 12, 7, 1, 199_000_000, 200_700_000, 2_000_000, 1_100_000, 1)]
        header = [4, 2, 7, 1, 0, 0, 1, 1, 9, 200_700_000, 0, 0, 0, 0, 1, 0]
        closed = (1, 4, 9, 1, 1, 1_100_000, 100_000, 0, 0,
                  2_000_000, 2_000_000, 2_100_000, 0, 0, 0, 0, 0)
        active = (2, 0, 0, 0, 0, 1_100_000, 0, 1_100_000, 0,
                  0, 0, 0, 0, 0, 0, 0, 0)
        report = replay(evidence(rows), 2, 7, 12_000_000,
                        summary(header, [closed], active))
        self.assertEqual(report["whole_windows"]["open_window"], 2)
        self.assertEqual(report["peak_owner_window_ns"], 1_100_000)

    def test_complete_prefix_binds_side_totals_even_with_omitted_windows(self):
        rows, windows = [], []
        for window in range(1, 19):
            first = 4 * window
            now = window * 100_000_000
            rows.extend([(first, 12, 7, window, now, now + 20_000, 2_000_000, 5_000, 1),
                         (first + 2, 259, 2, window, now + 40_000, now + 60_000, 2_000_000, 5_000, 1)])
            windows.append((window, first, first + 2, 1, 1, 5_000, 5_000, 0, 0,
                            2_000_000, 2_000_000, 2_005_000, 0, 0, 0, 0, 0))
        # One closed window is omitted, but all per-dispatch rows remain.
        header = [72, 2, 7, 16, 1, 0, 18, 18, rows[-1][0], rows[-1][5],
                  0, 0, 0, 0, 1, 0]
        raw = evidence(rows)
        replay(raw, 2, 7, 12_000_000, summary(header, windows[:16], windows[-1]))
        for owner, peer in ((19, 17), (17, 19)):
            changed = header.copy()
            changed[6:8] = [owner, peer]
            with self.subTest(owner=owner, peer=peer), self.assertRaises(ValueError):
                replay(raw, 2, 7, 12_000_000, summary(changed, windows[:16], windows[-1]))

    def test_gapped_closed_prefix_binds_first_dispatch(self):
        prefix, header, closed, active = sustained()
        retained = [list(row) for row in ROW.iter_unpack(prefix[HEADER.size:])]
        for row in retained:
            row[0] *= 2
        prefix = evidence(retained, omitted=10)
        closed = [list(row) for row in closed]
        active = list(active)
        for row in closed + [active]:
            row[1] *= 2
            row[2] *= 2
        header[8] *= 2
        replay(prefix, 2, 7, 12_000_000, summary(header, closed, active))
        wrong_first = [closed[0].copy(), *closed[1:]]
        wrong_first[0][1] += 1
        with self.assertRaises(ValueError):
            replay(prefix, 2, 7, 12_000_000, summary(header, wrong_first, active))

    def test_truncated_prefix_rejects_impossible_window_conservation(self):
        prefix, header, closed, active = sustained()
        # The first 128 turns are retained; these rows describe later turns.
        # No side can charge more than its turns times MAX_SLICE plus a
        # single possible carry; held_* are peaks, not unlimited grants.
        for label, changes in (
            ("two turns charged five ms", {5: 5_000_000, 9: 5_000_000, 11: 5_000_100}),
            ("two sides carry across one boundary", {7: 50, 8: 50}),
            ("carry above one slice", {5: 2_000_001, 7: 2_000_001, 9: 2_000_001, 11: 2_000_101}),
            ("one turn reserves three ms", {9: 3_000_000, 11: 3_000_050}),
            ("core peak exceeds two slices", {11: 4_000_001}),
        ):
            with self.subTest(label=label), self.assertRaises(ValueError):
                rows = list(closed)
                target = list(rows[1] if label != "one turn reserves three ms" and label != "core peak exceeds two slices" else active)
                for field, value in changes.items():
                    target[field] = value
                if label in ("one turn reserves three ms", "core peak exceeds two slices"):
                    replay(prefix, 2, 7, 12_000_000, summary(header, rows, target), 2)
                else:
                    rows[1] = target
                    replay(prefix, 2, 7, 12_000_000, summary(header, rows, active), 2)

    def test_truncated_prefix_accepts_one_carry_with_later_turns(self):
        prefix, header, closed, active = sustained()
        # A positive carry may arrive from the final turn of the prior row.
        # The existing prefix has no such crossing; use the first omitted
        # row as the origin and the next omitted row as the destination.
        rows = list(closed)
        row = list(rows[2])
        row[5] += 50
        row[7] = 50
        row[9] += 50
        row[11] += 50
        rows[2] = row
        replay(prefix, 2, 7, 12_000_000, summary(header, rows, active), 2)

    def test_equal_deadline_does_not_carry_to_the_next_window(self):
        rows = [(4, 12, 7, 1, 199_000_000, 200_000_000, 2_000_000, 1_100_000, 1),
                (6, 259, 2, 2, 200_000_000, 201_000_000, 2_000_000, 300_000, 1)]
        report = replay(evidence(rows), 2, 7, 12_000_000)
        self.assertEqual(report["peak_core_window_ns"], 1_100_000)


if __name__ == '__main__':
    unittest.main()
