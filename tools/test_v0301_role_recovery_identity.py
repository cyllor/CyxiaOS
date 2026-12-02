"""Synthetic witnesses for the actual signed recovery checker, not guest proof.

The production fixture writes the start time before its first phase, then
writes the observation time before publishing a completed phase. The
allocator retains the BootEpoch and consumes fresh u16 slots; gaps are valid.
"""
import unittest

from verify_v020_role_recovery import (
    BUSINESS, BUSINESS_READY, CONTROL_READY, NET_READY, PROBE_MAGIC, PROGRESS,
    RECOVERY, RESTART, RESTARTS, ROLES, STOP, WINDOW_NS, check_transitions,
)

EPOCH = 2
U64_MAX = (1 << 64) - 1
CPU = "V020_SIGNED_RESIDENT_CPU"
ORDER = tuple(role for role, _ in RESTARTS)


def row(name, a, b, c):
    return f"{name} a={a} b={b} c={c}"


def cap(slot, epoch=EPOCH):
    return (epoch << 16) | slot


def witness(epoch=EPOCH):
    lines = [row("SMP_BOOT_OK", 4, 15, 0), row("V020_W11_MEDIA_STEP", 4, 1, epoch),
             row(CONTROL_READY, epoch, 1, 9), row(BUSINESS_READY, epoch, 14, 0),
             row(NET_READY, epoch, 1, 443), row("V020_SIGNED_RESIDENT_BOOT", epoch, 8, 0)]
    lines += [row("V020_SIGNED_RESIDENT_ROLE", i, r, 1) for i, r in enumerate(ROLES)]
    initial, final = {}, {}
    receipts = [dict(seq=s, completed_ns=t * WINDOW_NS + 1)
                for s, t in ((9, 10), (15, 15), (46, 46), (81, 81))]
    lines.append(row(CPU, 1000, 1000, 100))
    for i, (role, reason) in enumerate(RESTARTS):
        j = ROLES.index(role)
        a, b = [0] * 16, [0] * 16
        a[:4] = [PROBE_MAGIC | role, epoch, 1, cap(0xC000 + j, epoch)]
        b[:4] = [PROBE_MAGIC | role, epoch, 2, cap(0xC000 + len(ROLES) + i, epoch)]
        a[4], a[6] = 2, 50_000_000
        b[6] = (1_600_000_000, 4_700_000_000, 8_000_000_000)[i]
        a[7] = (1_350_000_000, 4_450_000_000, 100_000_000)[i]
        b[7] = b[6] + 20_000_000
        if role != 11:
            a[5] = b[5] = 1
            b[4], b[13] = 3, U64_MAX
        else:
            b[4] = 4
            a[8] = b[8] = 1
            b[13] = b[14] = U64_MAX
        initial[role], final[role] = tuple(a), tuple(b)
        lines += [row(STOP, role, 1, reason), row(CPU, 1100 + 200*i, 1100 + 200*i, 150 + 100*i),
                  row(PROGRESS, (13, 44, 76)[i], (255 ^ (1 << j)) << 8, 0),
                  row(BUSINESS, 10 + 3*i, 10 + 3*i, 10 + 3*i),
                  row(BUSINESS, 11 + 3*i, 11 + 3*i, 11 + 3*i),
                  row(CPU, 1200 + 200*i, 1200 + 200*i, 200 + 100*i),
                  row(RECOVERY, 1, 100, 8_000_000), row(RESTART, role, 2, 0x50 + i)]
    lines.append(row(CPU, 1700, 1700, 450))
    return lines, initial, final, receipts


def change(probes, role, **slots):
    words = list(probes[role])
    for key, value in slots.items():
        words[int(key[1:])] = value
    probes[role] = tuple(words)


class RecoveryIdentityTests(unittest.TestCase):
    def check(self, lines, initial, final, receipts, epoch=EPOCH):
        return check_transitions(lines, epoch, initial, final, receipts, require_control_ready=True)

    def test_fresh_selectors(self):
        for name, slots in (("normal", (0xC008, 0xC009, 0xC00A)),
                            ("gaps", (0xC009, 0xC00C, 0xC011)),
                            ("last legal slot", (0xC008, 0xC009, 0xFFFF))):
            with self.subTest(case=name):
                lines, a, b, receipts = witness()
                for role, slot in zip(ORDER, slots, strict=True):
                    change(b, role, s3=cap(slot))
                self.check(lines, a, b, receipts)

    def test_reject_invalid_selectors(self):
        _, a, b, _ = witness()
        normal = tuple(b[r][3] for r in ORDER)
        cases = (
            ("own retired", (a[6][3], normal[1], normal[2])),
            ("zero", (0, normal[1], normal[2])),
            ("previous boot", (cap(0xC008, 1), normal[1], normal[2])),
            ("future boot", (normal[0], cap(0xC009, 3), normal[2])),
            ("sibling retired", (a[7][3], normal[1], normal[2])),
            ("unrestarted role", (cap(0xC002), normal[1], normal[2])),
            ("below initial slots", (cap(0xBFFF), normal[1], normal[2])),
            ("duplicate", (normal[0], normal[0], normal[2])),
            ("regression", (cap(0xC00C), cap(0xC00B), cap(0xC00D))),
            ("supervisor uses retired brain", (normal[0], normal[1], a[6][3])),
            ("supervisor wrong boot", (normal[0], normal[1], cap(0xC00A, 3))),
        )
        for name, selectors in cases:
            with self.subTest(case=name):
                lines, a, b, receipts = witness()
                for role, selector in zip(ORDER, selectors, strict=True):
                    change(b, role, s3=selector)
                with self.assertRaises(ValueError):
                    self.check(lines, a, b, receipts)

    def test_restart_asid_allocator_range_and_order(self):
        # The signed recovery loader reserves 0x50..0x7f for restarts.
        # Failed loads can consume ASIDs, so gaps are legal. This fixture
        # requires serial STOP/RESTART pairs, not concurrent allocations.
        cases = (
            ((0x50, 0x51, 0x52), True),
            ((0x51, 0x60, 0x7F), True),
            ((0x7D, 0x7E, 0x7F), True),
            ((0x4F, 0x51, 0x52), False),
            ((0x01, 0x51, 0x52), False),
            ((0x50, 0x80, 0x81), False),
            ((0x50, 0x51, 0xFF), False),
            ((0x52, 0x51, 0x53), False),
            ((0x50, 0x52, 0x51), False),
            ((0x50, 0x50, 0x52), False),
            ((0x50, 0x51, 0xA0), False),
            ((0, 0x51, 0x52), False),
        )
        for asids, valid in cases:
            with self.subTest(asids=asids):
                lines, a, b, receipts = witness()
                for i, role in enumerate(ORDER):
                    index = lines.index(row(RESTART, role, 2, 0x50 + i))
                    lines[index] = row(RESTART, role, 2, asids[i])
                if valid:
                    self.check(lines, a, b, receipts)
                else:
                    with self.assertRaises(ValueError):
                        self.check(lines, a, b, receipts)

    def test_legal_phase_and_time_boundaries(self):
        cases = [("normal", "initial", 6, {}),
                 ("old ops phase 1", "initial", 6, dict(s4=1, s7=0)),
                 ("old security phase 1", "initial", 7, dict(s4=1, s7=0)),
                 ("old ops phase 1 with timestamp", "initial", 6, dict(s4=1)),
                 ("old security phase 1 with timestamp", "initial", 7, dict(s4=1))]
        _, a, b, _ = witness()
        cases += [(f"replacement {role} equal tick", "final", role, dict(s7=b[role][6]))
                  for role in ORDER]
        for name, which, role, slots in cases:
            with self.subTest(case=name):
                lines, a, b, receipts = witness()
                change(a if which == "initial" else b, role, **slots)
                self.check(lines, a, b, receipts)

    def test_reject_contradictory_phases_and_times(self):
        _, a, b, _ = witness()
        cases = [
            ("old ops phase 3", "initial", 6, dict(s4=3)),
            ("old security phase 4", "initial", 7, dict(s4=4)),
            ("old ops phase 2 zero timestamp", "initial", 6, dict(s7=0)),
            ("old security phase 2 early timestamp", "initial", 7, dict(s7=a[7][6]-1)),
            ("new ops phase 3 zero timestamp", "final", 6, dict(s7=0)),
            ("new security phase 3 early timestamp", "final", 7, dict(s7=b[7][6]-1)),
            ("new supervisor phase 4 early timestamp", "final", 11, dict(s7=b[11][6]-1)),
            ("new ops incomplete", "final", 6, dict(s4=2)),
            ("new supervisor incomplete", "final", 11, dict(s4=3)),
            ("old ops phase 1 early timestamp", "initial", 6, dict(s4=1, s7=a[6][6]-1)),
            ("old security phase 1 early timestamp", "initial", 7, dict(s4=1, s7=a[7][6]-1)),
        ]
        cases += [(f"retired {role} timestamp after replacement start", "initial", role,
                   dict(s7=b[role][6]+1)) for role in ORDER]
        for name, which, role, slots in cases:
            with self.subTest(case=name):
                lines, a, b, receipts = witness()
                change(a if which == "initial" else b, role, **slots)
                with self.assertRaises(ValueError):
                    self.check(lines, a, b, receipts)

    def test_initial_brain_fixture_wait_witness(self):
        # These are the diagnostic producer's waits, not system recovery SLOs.
        for role, delay in ((6, 1_300_000_000), (7, 4_400_000_000)):
            for phase in (1, 2):
                for offset in (-delay, -delay + 1, -delay // 2, -100, -2, -1, 0, 1):
                    with self.subTest(role=role, phase=phase, offset=offset):
                        lines, a, b, receipts = witness()
                        change(a, role, s4=phase, s7=a[role][6] + delay + offset)
                        if offset < 0:
                            with self.assertRaises(ValueError):
                                self.check(lines, a, b, receipts)
                        else:
                            self.check(lines, a, b, receipts)

    def test_signed_clock_representation(self):
        # clock() succeeds only for positive i64; slot 7 may be zero
        # in an incomplete initial brain probe. Do not impose a new SLO.
        for role in ORDER:
            for value in ((1 << 63) - 1, 1 << 63, U64_MAX):
                with self.subTest(role=role, value=value):
                    lines, a, b, receipts = witness()
                    change(b, role, s7=value)
                    if value < 1 << 63:
                        self.check(lines, a, b, receipts)
                    else:
                        with self.assertRaises(ValueError):
                            self.check(lines, a, b, receipts)

        # Keep ordering intact while mutating each of the four clock slots.
        for role in ORDER:
            for slot in (6, 7):
                with self.subTest(role=role, initial_slot=slot):
                    lines, a, b, receipts = witness()
                    high = 1 << 63
                    change(b, role, s6=high + 10_000_000_000, s7=high + 10_000_000_001)
                    change(a, role, **({"s6": high, "s7": high + 4_400_000_000}
                                      if slot == 6 else {"s7": high}))
                    if role == 11:
                        receipts[3]["completed_ns"] = high + 10_000_000_002
                    with self.assertRaises(ValueError):
                        self.check(lines, a, b, receipts)

    def test_progress_evidence_is_consistent_across_recoveries(self):
        def check_case(windows=None, business=None, high_field=None, valid=False):
            lines, initial, final, receipts = witness()
            progress_indices = [i for i, line in enumerate(lines) if line.startswith(PROGRESS + " ")]
            business_indices = [i for i, line in enumerate(lines) if line.startswith(BUSINESS + " ")]
            for n, i in enumerate(progress_indices):
                a, b, c = (int(part.split("=")[1]) for part in lines[i].split()[1:])
                if windows is not None:
                    a = windows[n]
                if high_field == "b":
                    b |= 1 << 16
                if high_field == "c":
                    c |= 1 << 16
                lines[i] = row(PROGRESS, a, b, c)
            if business is not None:
                for i, sample in zip(business_indices, business, strict=True):
                    lines[i] = row(BUSINESS, *sample)
            if valid:
                self.check(lines, initial, final, receipts)
            else:
                with self.assertRaises(ValueError):
                    self.check(lines, initial, final, receipts)

        cases = (
            dict(windows=(13, 13, 13)),
            dict(windows=(13, 12, 11)),
            dict(windows=(13, 14, 15)),
            # The producer derives each index from a u64 nanosecond clock.
            # Exercise the Supervisor interval, which has no D01 timestamp
            # comparison to mask an otherwise accepted impossible index.
            dict(windows=(13, 44, U64_MAX // WINDOW_NS), valid=True),
            dict(windows=(13, 44, U64_MAX // WINDOW_NS + 1)),
            dict(windows=(13, 44, U64_MAX)),
            dict(windows=(13, 44, U64_MAX + 1)),
            dict(business=[(n,) * 3 for n in (10, 11, 1, 2, 3, 4)]),
            dict(business=[(10, 10, 10), (11, 11, 11), (13, 1, 13),
                           (14, 2, 14), (16, 16, 16), (17, 17, 17)]),
            dict(high_field="b"),
            dict(high_field="c"),
            dict(windows=(13, 17, 21), valid=True),
            dict(business=[(n,) * 3 for n in (10, 11, 11, 12, 12, 13)], valid=True),
        )
        for case in cases:
            with self.subTest(case=case):
                check_case(**case)

    def test_business_ready_precedes_runtime_witnesses(self):
        for prefix in (NET_READY, PROGRESS, BUSINESS, STOP, RESTART):
            with self.subTest(prefix=prefix):
                lines, a, b, receipts = witness()
                ready = lines.pop(lines.index(row(BUSINESS_READY, EPOCH, 14, 0)))
                index = next(i for i, line in enumerate(lines) if line.startswith(prefix + " "))
                lines.insert(index + 1, ready)
                with self.assertRaises(ValueError):
                    self.check(lines, a, b, receipts)

    def test_boot_roster_publication_order(self):
        boot = row("V020_SIGNED_RESIDENT_BOOT", EPOCH, len(ROLES), 0)
        role_rows = [row("V020_SIGNED_RESIDENT_ROLE", i, r, 1) for i, r in enumerate(ROLES)]
        for case in ("normal", "unrelated interleave", "boot after roles",
                     "roster before business ready", "roster after all runtime",
                     "roles after first stop", "progress before final role",
                     "network ready after boot", "missing boot", "reverse roles"):
            with self.subTest(case=case):
                lines, a, b, receipts = witness()
                roster = [boot, *role_rows]
                if case == "unrelated interleave":
                    lines.insert(lines.index(role_rows[3]), "OTHER_DIAGNOSTIC a=0 b=0 c=0")
                elif case == "boot after roles":
                    lines.remove(boot)
                    lines.insert(lines.index(role_rows[-1]) + 1, boot)
                elif case == "roster before business ready":
                    lines = [line for line in lines if line not in roster]
                    i = lines.index(row(BUSINESS_READY, EPOCH, 14, 0))
                    lines[i:i] = roster
                elif case == "roster after all runtime":
                    lines = [line for line in lines if line not in roster] + roster
                elif case == "roles after first stop":
                    lines = [line for line in lines if line not in role_rows]
                    i = next(i for i, line in enumerate(lines) if line.startswith(STOP + " "))
                    lines[i + 1:i + 1] = role_rows
                elif case == "progress before final role":
                    progress = next(line for line in lines if line.startswith(PROGRESS + " "))
                    lines.remove(progress)
                    lines.insert(lines.index(role_rows[-1]), progress)
                elif case == "network ready after boot":
                    net = next(line for line in lines if line.startswith(NET_READY + " "))
                    lines.remove(net)
                    lines.insert(lines.index(boot) + 1, net)
                elif case == "missing boot":
                    lines.remove(boot)
                elif case == "reverse roles":
                    i = lines.index(role_rows[0])
                    lines[i:i + len(role_rows)] = reversed(role_rows)
                if case in ("normal", "unrelated interleave"):
                    self.check(lines, a, b, receipts)
                else:
                    with self.assertRaises(ValueError):
                        self.check(lines, a, b, receipts)

    def test_recovery_debit_presence_per_observed_interval(self):
        # This verifies only temporal presence of a generic recovery debit,
        # not role identity or actual guest CPU-window attribution.
        for label, slots in (("before", (-1, -1, -1)), ("after", (3, 3, 3)),
                             ("first", (0, 0, 0)), ("last", (2, 2, 2)),
                             ("middle missing", (0, 0, 2)), ("first missing", (1, 2, 2)),
                             ("each interval", (0, 1, 2)), ("extra legal debit", (-1, 0, 1, 2, 3))):
            with self.subTest(case=label):
                lines, a, b, receipts = witness()
                debit = row(RECOVERY, 1, 100, 8_000_000)
                lines = [line for line in lines if line != debit]
                for slot in slots:
                    if slot == -1:
                        index = next(i for i, line in enumerate(lines) if line.startswith(STOP + " "))
                    elif slot == 3:
                        index = len(lines) - 1
                    else:
                        index = lines.index(row(RESTART, ORDER[slot], 2, 0x50 + slot))
                    lines.insert(index, debit)
                if label in ("each interval", "extra legal debit"):
                    self.check(lines, a, b, receipts)
                else:
                    with self.assertRaises(ValueError):
                        self.check(lines, a, b, receipts)

    def test_existing_receipt_and_recovery_checks(self):
        for name, role, slots in (("old generation", 6, dict(s2=1)),
                                  ("failed replacement", 7, dict(s15=1)),
                                  ("old snapshot accepted", 6, dict(s13=0)),
                                  ("missing new snapshot", 7, dict(s5=0)),
                                  ("audit sequence changed", 11, dict(s8=2)),
                                  ("old audit ACK accepted", 11, dict(s14=0))):
            with self.subTest(case=name):
                lines, a, b, receipts = witness()
                change(b, role, **slots)
                with self.assertRaises(ValueError):
                    self.check(lines, a, b, receipts)
        for name in ("no control ready", "no business progress", "no recovery debit", "receipt outside outage"):
            with self.subTest(case=name):
                lines, a, b, receipts = witness()
                if name == "receipt outside outage":
                    receipts[1]["completed_ns"] = b[6][6]
                else:
                    prefix = {"no control ready": CONTROL_READY, "no business progress": BUSINESS,
                              "no recovery debit": RECOVERY}[name]
                    lines = [line for line in lines if not line.startswith(prefix + " ")]
                with self.assertRaises(ValueError):
                    self.check(lines, a, b, receipts)


if __name__ == "__main__":
    unittest.main()
