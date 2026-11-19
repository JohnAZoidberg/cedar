# CY4500 vs. POWER-Z KM003C

cedar records from two USB-PD capture devices: the Cypress / Infineon
**CY4500 EZ-PD Protocol Analyzer** and the ChargerLab **POWER-Z KM003C**. Both
produce the same `.ccgx3` / `.csv` / `.html` output, but they don't capture
the same things.

In short: the CY4500 is a PD **protocol analyzer**. The KM003C is a **power
meter** that also sees PD traffic well enough to show how a negotiation went.

Markers used below:

- ✅ **observed**: confirmed with real hardware; the recordings are in
  `tests/fixtures/km003c-*.txt`.
- 📐 **from code**: follows from cedar's decoder or the
  [km003c-rs](https://github.com/okhsunrog/km003c-rs) protocol notes.
- ❔ **unverified**: expected, not yet seen.

## PD capture

| | CY4500 | KM003C |
|---|---|---|
| **Timestamps** | µs, start and end of every message, so real duration and gaps | 1 ms, start only ✅. cedar lays out messages that share a millisecond back to back using their estimated wire duration, so the *duration* column is an estimate |
| **Extended messages** (Source/Sink Capabilities Extended, Status, Battery Capabilities, Manufacturer Info, EPR Source Capabilities, …) | Full payload, chunked messages reassembled and decoded | **Message header only; the meter drops the payload** ✅ (Apple display fixture). Shown as `(payload not captured)` |
| **Errored packets** | CRC and EOP errors flagged (`ER_CRC`, `ER_EOP`) | Not reported; only valid messages are seen 📐 |
| **Hard Reset / Cable Reset** | Reported as their own SOP types | Unknown ❔; none occurred in the recordings so far |
| **SOP types** | SOP, SOP', SOP'', and the debug variants | SOP and SOP' ✅; SOP'' assumed to be code 2 ❔ |
| **Attach / detach** | VBUS and CC events (`VBUS_UP`/`VBUS_DN`, CC current level, `DETACH`) ✅. Reports the current VBUS state as an event when recording starts, and sees VBUS bounce on plug-in even when CC stays clean | CC connect/disconnect only, mapped to `VBUS_UP`/`VBUS_DN` ✅. They're CC-based, so an "attach" can appear while VBUS is still at 0 V, and the CC line bounces a few times on plug-in. A detach arrives about 270 ms before the CY4500's, which waits for VBUS to decay. Nothing is reported for a device that was already attached when recording started |
| **Transport** | Device streams packet records continuously | Host polls (cedar: every ~10 ms) and the meter queues events in between. Whether a long burst can overflow the queue is unknown ❔ |

## Measurement

| | CY4500 | KM003C |
|---|---|---|
| **VBUS / current / CC trace** | Continuous high-rate stream on its own endpoint | One sample per poll, about 100 Hz in cedar ✅. The meter can stream up to 1000 SPS ("AdcQueue"), but that needs an authentication handshake cedar doesn't do yet 📐 |
| **Current resolution** | About 2.8 mA per ADC count (`(raw − 2048) × 100 / 36` mA) 📐, not usable for low currents | Measurement block: 1 µA, fresh on every ~100 Hz poll, plus the meter's own 1 s average ✅. `cedar meter` uses this. With nothing attached it reads a few hundred µA either side of zero, so measure a zero offset. The PD status block that `cedar record` uses reports whole mA |
| **Current direction** | Magnitude only | Signed ✅ (power flowing male → female reads negative). cedar currently stores the magnitude, to match the CY4500 / `.ccgx3` model |
| **VBUS range** | cedar's scaling (`raw × 3296 × 11 / 4096` mV on a 12-bit ADC) tops out near 36 V, below 48 V EPR 📐 | Rated to about 50 V by ChargerLab; tested only to 20.6 V so far |
| **VBUS per packet** | Sampled with the packet (≈9 mV steps) | The previous poll's reading (≤10 ms old), stored in CY4500 counts (≈9 mV steps) |
| **Other channels** | None | D+ / D− voltage, temperature, on-device logging, its own display 📐. cedar doesn't use these |

## Side by side

Both devices recorded in series at the same time: laptop ← KM003C ← CY4500
← 20 V @ 3 A adapter (VID 0x32ac PID 0x000b), with the laptop drawing about
2.86 A. The capture was taken idle and then with the adapter plugged in each
way round. These recordings aren't in `tests/fixtures`.

- **PD messages match** ✅. Both saw the same messages with identical header
  and data words in both orientations. Message-to-message timing agrees to
  within 1 ms (Source_Capabilities → PS_RDY: 114.2 / 115.8 ms on the CY4500,
  114 / 115 ms on the KM003C).
- **The CY4500 reads VBUS 0.7–2.4% low, depending on plug orientation and voltage** ✅.
  Power flows through the CY4500 first, so the KM003C should read slightly
  *lower*. It reads higher. With a multimeter on the CY4500's own VBUS pins,
  so that nothing sits between the probe and the analyzer:

  | Adapter | CY4500 CC | Multimeter | CY4500 | KM003C | Current |
  |---|---|---|---|---|---|
  | 20 V #1 | CC2 | 19.46 V | −438 mV (−2.25%) | −43 mV | 2.86 A |
  | 20 V #2, flipped | CC2 | 19.51 V | −440 mV (−2.26%) | −44 mV | 2.86 A |
  | 65 W | CC2 | 19.62 V | −451 mV (−2.30%) | −60 mV | 3.09 A |
  | 140 W | CC2 | 19.53 V | −461 mV (−2.36%) | −93 mV | 4.76 A |
  | 20 V #2 | CC1 | 19.50 V | −338 mV (−1.73%) | −45 mV | 2.86 A |
  | EPR | CC1 | 27.49 V | −519 mV (−1.89%) | −63 mV | 3.44 A |

  With power flowing the other way, the laptop or another computer
  supplying 5 V through the KM003C and then the CY4500 to a non-PD USB device:

  | Source | CY4500 CC | Multimeter | CY4500 | KM003C (upstream) | Current |
  |---|---|---|---|---|---|
  | Laptop, 1.5 A Rp | CC1 | 5.10 V | −37 mV (−0.7%) | +23 mV (+0.45%) | 31 mA |
  | Other computer, 3 A Rp | CC2 | 4.94 V | −81 mV (−1.6%) | +49 mV (+1.0%) | 1.40 A |

  The adapter makes no real difference. Load current barely matters either:
  2.86 A to 4.76 A on CC2 adds only 23 mV (about 12 mΩ). What matters is the
  CC line the CY4500 reports as active, and the voltage. On CC2 it reads
  about 1.6% low at 5 V and 2.3% low at 19.5 V. On CC1 it reads 0.7% low at
  5 V, 1.7% at 19.5 V and 1.9% at 27.5 V. So it's neither a fixed offset nor
  a clean gain.

  The KM003C has a small positive offset of its own: +23 mV at 31 mA, where
  connector drop is negligible. At 1.40 A the +49 mV gap is about that offset
  plus roughly 16 mΩ of connector drop, the same resistance its gaps in the
  other direction imply (15–20 mΩ times the current, with the KM003C
  downstream). It's still within about 1% everywhere, against the CY4500's
  0.7–2.4%. Trust the KM003C for VBUS.
- **The CY4500 reads current about 1.5% low** ✅: 2,823 mA (sd 55 mA) against
  2,863 mA (sd 0.6 mA) at 20 V, the same in both orientations, and 1,381 mA
  against 1,402 mA at 5 V.
- **Idle noise** ✅. With nothing attached the CY4500 shows VBUS up to 106 mV
  and current up to 30 mA. The KM003C stays under 6 mV and 1 mA.
- **CC line labelling** ✅. In the first two runs (orientations A and B) the
  devices reported opposite CC lines: the CY4500 saw the pull-up on CC1
  where the KM003C saw it on CC2, and flipping the plug swapped both. In the
  later multimeter runs they agree every time, although neither device was
  replugged. The KM003C stayed self-consistent throughout: about 1.34 V always
  appeared on its CC2 and about 1.67 V on its CC1. The CY4500's labels swapped
  relative to it between runs B and the first multimeter run, and its
  orientation-dependent VBUS offset (above) went with its own label, not with
  the KM003C's. cedar passes both straight through (KM003C status block
  offsets 8/10, CY4500 scope record offsets 6/8), so the swap comes from the
  CY4500 itself. What triggers it is unknown ❔.

## Practical

| | CY4500 | KM003C |
|---|---|---|
| **USB interface** | Vendor interface 0, needs the WinUSB capture firmware | Vendor bulk interface 0 only ✅. Its HID interface answers measurement reads, but enabling the PD monitor over HID wedged the interface, and polling PD data over HID made the meter re-enumerate |
| **Linux setup** | `contrib/99-cy4500.rules` | `contrib/71-powerz-km003c.rules`. cedar detaches the `powerz` hwmon driver while recording and libusb reattaches it afterwards ✅ |
| **`cedar version`** | Firmware version | USB `bcdDevice` only; the firmware version sits behind an encrypted memory read 📐 |
| **High-speed pass-through** | Inline on CC | An Apple display came up at USB4 / Thunderbolt Gen4 through the meter ✅. A first attempt had no picture with an identical PD exchange, so the meter can't be ruled out as a factor on marginal links |
| **Source/sink role** | Adds its own termination on CC: `cedar termination none\|rp\|ra\|rd` ✅. `rp` makes the source see a detach and turn VBUS off until `none`; `ra`/`rd` leave VBUS on. The setting persists after cedar exits | Can trigger PD/QC voltages from its own menu; not exposed over USB in cedar |

## When to use which

**Use the CY4500** when you need to debug the protocol itself: extended or EPR
messages, timing between messages (e.g. tSenderResponse, tPSTransition), CRC
errors, Hard Resets, or a capture to hand to someone else as evidence.

**Use the KM003C** to see what was negotiated: offered capabilities, the
request, the resulting contract, cable and partner identity, and alt-mode entry.
It also shows how much power actually flows and in which direction. It's
small, cheap, and easy to leave inline.

## Possible KM003C improvements in cedar

- Implement the AdcQueue authentication so the scope trace can run at
  1000 SPS instead of one sample per poll.
- Store current direction (the `.ccgx3` scope model only has a magnitude, so
  this would need an extra channel or a cedar-specific field).
- Confirm how the meter reports Hard Reset and SOP'' and map them explicitly.
