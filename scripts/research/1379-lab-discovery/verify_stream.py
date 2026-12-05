"""Receipt verifier for the stream cases of the Book 2 lab guest (sim.cpio).

A stream case boots the simulator with the ported CIO2 driver, lets the stream worker capture
frames through the driver's own buffers and judges what the guest printed: the event tuple
exactly, and the effect records against contract/expected-stream.txt, where a rule line
judges a port's DMA frame records as a whole. Records carry metadata only, never pixel bytes.
"""

from collections import Counter
from dataclasses import dataclass, field
import re

import run_discovery as rd
from run_guest import NON_PRINTABLE, receipt_lines

ROLES = ("worker", "supervisor", "kernel")
OPTICS_IDLE = "MODEL-OPTICS emitter dark detector off calibrated 0 cutoff released strobe 0"

def _ports(*standby: int, streaming: tuple[int, ...] = (), backend: tuple[int, ...] = ()) -> tuple[str, ...]:
    """The PORTS lines after a case, with the sensors of STANDBY stopped, those of STREAMING still streaming,
    every receiver disabled and the backends of BACKEND left enabled."""
    def sensor(p: int) -> str:
        return "streaming" if p in streaming else "standby" if p in standby else "off"
    return tuple(f"PORTS {p} sensor={sensor(p)} receiver=0 backend={1 if p in backend else 0}" for p in range(4))


# The front sensor is on port 0: no stream case sets book2_lab_sim.front_port.
PORTS_IDLE, PORTS_AFTER_IR, PORTS_AFTER_FRONT, PORTS_AFTER_BOTH = _ports(), _ports(1), _ports(0), _ports(0, 1)
# The IR stream's report: four buffers with sequences 2 to 5, an event for each sequence 0 to 5, the
# synthetic words, and STREAMOFF's result.
IR_STREAM = "OK frames=4 seq=2,3,4,5 sync=0-5 bytes=399360 words=ok streamoff=0"
RULE = re.compile(r"rule dma port ([0-3]) (?:(ignore)|done (>=|=)([0-9]+) bytes ([0-9]+) first ([0-9]+) "
                  r"slots ([0-9]+(?:,[0-9]+)*)((?: except [0-9]+ bytes [0-9]+)*))")
EXCEPT = re.compile(r" except ([0-9]+) bytes ([0-9]+)")
FRAME = re.compile(r"dma ([0-3]) frame ")
START = re.compile(r"dma ([0-3]) frame ([0-9]+) start")
DONE = re.compile(r"dma ([0-3]) frame ([0-9]+) done slot ([0-9]+) bytes ([0-9]+)")
HALTED = re.compile(r"dma ([0-3]) halted ")
# Two kernel lines of the serial log that the README states, each exclusive to its case: the pinned CIO2
# driver's dev_err when the DMA does not halt, in halt-never and in no other case, naming its one channel,
# CIO2_DMA_CHAN 0 (ipu3-cio2.c:543), on the case's CIO2 device of instance 1; and the kernel core's
# dev_warn when a sensor's stop fails, in sensor-stop-fail and in no other case.
CANNOT_HALT = re.compile(r"\[ *[0-9]+\.[0-9]+\] ipu3-cio2 book2-lab-cio2\.1: DMA 0 can not be halted")
# The failed stop is the modeled IR sensor's, the OV7251's platform device of instance 1.
STOP_FAILED = re.compile(r"\[ *[0-9]+\.[0-9]+\] platform book2-lab-ov7251\.1: disabling streaming failed \(-5\)")
# The suffix any occurrence of a judging rule may carry, and every occurrence of a repeated rule but the
# last of its stream must: the last frame record of its block.
ENDS = re.compile(r"(rule .*) ends (start|done) ([0-9]+)")


@dataclass(frozen=True)
class StreamCase:
    image: str
    routes: tuple[str, ...]
    faults: tuple[str, ...]
    calibrate: bool
    events: tuple[str, ...]


def _events(report: str, ports: tuple[str, ...], calibrate: bool = False, optics: str = OPTICS_IDLE) -> tuple[str, ...]:
    return rd.PREFIX + (("DETECTOR_CALIBRATED",) if calibrate else ()) + (
        "WORKER_READY", "STREAM " + report, optics) + ports + ("WORKER_EXITED 0",)


def _optics(calibrated: int, cutoff: str, strobe: int) -> str:
    """The model's line after an optics case, its emitter dark and its detector off."""
    return f"MODEL-OPTICS emitter dark detector off calibrated {calibrated} cutoff {cutoff} strobe {strobe}"


# The strobe and optics cases' reports: the control's readback after the idle write of 1, the IR stream
# as stream-ir reports it, the worker's step and STREAMOFF's result. strobe= is the readback after the
# stop, where the cache stays. strobe-left-armed streams twice and reports each stream in one field,
# <frames>:<sequences>:<FRAME_SYNC sequences>:<bytes>:<words>.
IR_FRAMES = "frames=4 seq=2,3,4,5 sync=0-5 bytes=399360 words=ok"
IR_BRIEF = "4:2,3,4,5:0-5:399360:ok"


# Each case is also a row of the supervisor's case table, with the same routes and faults.
STREAM_CASES = {
    "stream-ir": StreamCase("sim.cpio", ("IR",), (), False, _events(IR_STREAM, PORTS_AFTER_IR)),
    "empty-entry": StreamCase("sim.cpio", ("IR",), ("dma-empty-entry 4",), False, _events(
        "OK frames=2 seq=2,3 sync=0-4 bytes=399360 words=ok dqbuf=110 streamoff=0", PORTS_AFTER_IR)),
    # The two-LOP fill: one front frame is 6469632 bytes.
    "stream-front": StreamCase("sim.cpio", ("front",), (), False, _events(
        "OK frames=4 seq=2,3,4,5 sync=0-5 bytes=6469632 words=ok streamoff=0", PORTS_AFTER_FRONT)),
    # The six TRY_FMT rows of the pinned cio2_v4l2_try_fmt (ipu3-cio2.c:1095-1124), in order:
    # fourcc/size/bytesperline/sizeimage of an unknown FourCC; size/bytesperline/sizeimage of
    # IPU3_Y10 at 5000x4000, of 641x481 and of 0x0; the planes of a two-plane request; the field
    # (V4L2_FIELD_NONE) and colorspace (V4L2_COLORSPACE_RAW) of a request with another field.
    "try-fmt": StreamCase("sim.cpio", ("IR",), (), False, _events(
        "OK unknown=0x47337069/640x480/832/399360 large=4224x3136/5440/17059840 odd=641x481/832/400192 "
        "zero=0x0/0/0 planes=1 field=1 colorspace=11", PORTS_IDLE)),
    # The errnos of the four refused starts in order, ENOLINK, EPIPE, EINVAL and EINVAL, then the
    # fifth start's STREAMON result and its stream as stream-ir reports it.
    "link-validate": StreamCase("sim.cpio", ("IR",), (), False, _events(
        "OK disabled=67 default=32 size=22 code=22 streamon=0 frames=4 seq=2,3,4,5 sync=0-5 bytes=399360 "
        "words=ok streamoff=0", PORTS_AFTER_IR)),
    # The one DMA channel: counts only, because the front queue's buffers hold whichever frames
    # the channel delivered.
    "shared-channel": StreamCase("sim.cpio", ("front", "IR"), (), False, _events(
        "OK ir-after-start=0 ir-after-stop=0 front=4", PORTS_AFTER_BOTH)),
    # The stop faults. Each streams as stream-ir does and its stop is judged from the records: the
    # report says the capture was whole and STREAMOFF returned 0 however the stop went.
    "halt-late": StreamCase("sim.cpio", ("IR",), ("dma-halt-late",), False, _events(IR_STREAM, PORTS_AFTER_IR)),
    "halt-never": StreamCase("sim.cpio", ("IR",), ("dma-halt-never",), False, _events(IR_STREAM, PORTS_AFTER_IR)),
    # The stuck MIPI backend stays enabled after the stop.
    "receiver-stuck": StreamCase("sim.cpio", ("IR",), ("receiver-disable-stuck",), False, _events(
        IR_STREAM, _ports(1, backend=(1,)))),
    # STREAMON refused with EIO (5); the sensor stays in standby.
    "sensor-start-fail": StreamCase("sim.cpio", ("IR",), ("sensor-start-fail",), False, _events(
        "OK streamon=5", PORTS_AFTER_IR)),
    # The refused standby leaves the sensor streaming after STREAMOFF.
    "sensor-stop-fail": StreamCase("sim.cpio", ("IR",), ("sensor-stop-fail",), False, _events(
        IR_STREAM, _ports(streaming=(1,)))),
    # The frame faults, seen from outside: each dequeued frame's kernel sequence and the frame number
    # in its first word. Frame 2 is dropped, so the word numbers run one ahead; frame 5 is short, so
    # the buffer of sequence 4 keeps bytesused 399360 and a stale last word; from frame 7 no frame
    # starts, so no FRAME_SYNC event past sequence 5 arrives by the end of the fifth dequeue's wait.
    "frame-faults": StreamCase("sim.cpio", ("IR",), ("frame-drop 2", "frame-short 5", "frame-stall 7"), False,
                               _events("OK frames=4 pairs=2:3,3:4,4:5,5:6 short=4 dq=110 stalled=1",
                                       PORTS_AFTER_IR)),
    # Frame 2 carries the words of frame 1: the word number of sequence 2 is one behind.
    "frame-repeat": StreamCase("sim.cpio", ("IR",), ("frame-repeat 2",), False, _events(
        "OK frames=4 pairs=2:1,3:3,4:4,5:5 repeat=2", PORTS_AFTER_IR)),
    # The OV7251 strobe and the optics model. Strobe 1 is written while idle and cached; STREAMON
    # reapplies it and lights the emitter; 0 written while streaming reaches the register.
    "strobe-idle-then-stream": StreamCase("sim.cpio", ("IR",), (), True, _events(
        f"OK idle-strobe=1 {IR_FRAMES} streaming-strobe=0 streamoff=0", PORTS_AFTER_IR, True,
        _optics(1, "released", 0))),
    # The cutoff ends emission in each stream; released in standby, it lets the cache light the second.
    "strobe-left-armed": StreamCase("sim.cpio", ("IR",), (), True, _events(
        f"OK idle-strobe=1 stream1={IR_BRIEF} engage1=done streamoff1=0 release=done strobe=1 "
        f"stream2={IR_BRIEF} engage2=done streamoff2=0", PORTS_AFTER_IR, True, _optics(1, "engaged", 1))),
    # The cutoff does not engage, so the emitter stays lit until the stop.
    "cutoff-missing": StreamCase("sim.cpio", ("IR",), ("cutoff-missing",), True, _events(
        f"OK idle-strobe=1 {IR_FRAMES} engage=done streamoff=0 strobe=1", PORTS_AFTER_IR, True,
        _optics(1, "released", 1))),
    # The emitter is lit and dark while the calibrated detector records nothing: a mismatch.
    "detector-absent": StreamCase("sim.cpio", ("IR",), ("detector-absent",), True, _events(
        f"OK idle-strobe=1 {IR_FRAMES} streamoff=0 strobe=1", PORTS_AFTER_IR, True, _optics(1, "released", 1))),
    # No calibration: no detector record at all.
    "detector-uncalibrated": StreamCase("sim.cpio", ("IR",), (), False, _events(
        f"OK idle-strobe=1 {IR_FRAMES} streamoff=0 strobe=1", PORTS_AFTER_IR, False, _optics(0, "released", 1))),
    # The ImgU model. busy is the errno of a STREAMON on pipe 0's input node while pipe 1 streams, EBUSY; the
    # sequences are each node's for two inputs, from 1 on the capture nodes and 0 on the input, which the
    # pinned driver does not stamp; params counts the parameters buffers done; statsize
    # is the statistics buffersize the driver gave, sizeof(struct ipu3_uapi_stats_3a) of the pinned header;
    # words=ok says every word of each output and viewfinder frame is the input's transform.
    "imgu-pipe": StreamCase("sim.cpio", ("ImgU", "ImgU pipe 0 input"), (), False, _events(
        "OK busy=16 frames=2 in=0,0 out=1,2 vf=1,2 stat=1,2 params=1 statsize=125664 words=ok "
        "color=11/0/0/0,8/0/0/0,8/0/0/0 stats=ok streamoff=0",
        PORTS_IDLE)),
    # A front frame imported into the ImgU input with DMABUF: front is the CIO2 sequence exported.
    "imgu-import": StreamCase("sim.cpio", ("front", "ImgU"), (), False, _events(
        "OK front=2 frames=1 in=0 out=1 vf=1 stat=1 params=0 statsize=125664 words=ok "
        "color=11/0/0/0,8/0/0/0,8/0/0/0 stats=ok streamoff=0",
        PORTS_AFTER_FRONT)),
}

# Each modeled stop fault changes one stage outcome and its terminal bitmap.
IMGU_STOP_FAULTS = {
    "imgu-stop-sp0-idle": ("imgu-sp0-idle-timeout", "sp0-idle ok", "sp0-idle timeout", 0x555559),
    "imgu-stop-sp0-term": ("imgu-sp0-not-terminated", "sp0-terminated ok",
                          "sp0-terminated not-terminated", 0x555565),
    "imgu-stop-isp-idle": ("imgu-isp-idle-timeout", "isp-idle ok", "isp-idle timeout", 0x555595),
    "imgu-stop-cleanup": ("imgu-cleanup-timeout", "hw-cleanup ok", "hw-cleanup timeout", 0x555655),
}
for case, (fault, _, _, _) in IMGU_STOP_FAULTS.items():
    pipe = STREAM_CASES["imgu-pipe"]
    events = tuple("STREAM OK " + event.removeprefix("STREAM OK busy=16 ")
                   if event.startswith("STREAM OK busy=16 ") else event for event in pipe.events)
    STREAM_CASES[case] = StreamCase(pipe.image, ("ImgU",), (fault,), pipe.calibrate, events)

IMGU_START_CASES = {
    "imgu-fw-no-binary": "OK format=22",
    "imgu-fw-start-fail": "OK input-streamon=0 streamoff=0",
    "imgu-subdev-fmt-fail": "OK input-streamon=22 streamoff=0",
}
for case, report in IMGU_START_CASES.items():
    STREAM_CASES[case] = StreamCase("sim.cpio", ("ImgU",), (case,), False, _events(report, PORTS_IDLE))
STREAM_CASES["imgu-fw-absent"] = StreamCase("sim.cpio", (), (), False, rd.PREFIX + ("IMGU_ABSENT",))

# The sensor whose stream-on record begins a stream on each port. No stream case sets front_port.
SENSOR_PORTS = {"ov5693_2-0036": 0, "ov7251_4-0060": 1}
STREAM_ON = re.compile(r"(?:worker|supervisor|kernel) sensor (\S+) stream-on")


@dataclass(frozen=True)
class Rule:
    port: int
    ignore: bool
    exact: bool = False
    count: int = 0
    size: int = 0
    slots: tuple[int, ...] = ()
    sizes: dict = field(default_factory=dict)


def parse_rule(line: str) -> Rule:
    match = RULE.fullmatch(line)
    if match is None:
        raise ValueError(f"malformed rule line: {line}")
    port = int(match[1])
    if match[2]:
        return Rule(port, True)
    count, first = int(match[4]), int(match[6])
    slots = tuple(int(s) for s in match[7].split(","))
    if first != len(slots) or first > count:
        raise ValueError(f"rule lists {len(slots)} slots for its first {first} of {count} frames: {line}")
    sizes = {}
    for seq, size in EXCEPT.findall(match[8]):
        if int(seq) in sizes:
            raise ValueError(f"rule names frame {seq} twice: {line}")
        sizes[int(seq)] = int(size)
    return Rule(port, False, match[3] == "=", count, int(match[5]), slots, sizes)


def judge_rule(rule: Rule, records: list[str]) -> None:
    """Judges one port's frame records, each "<role> <text>" in log order."""
    where = f"dma port {rule.port}"
    if rule.ignore:
        return
    expected, open_start, done = 0, None, []
    for record in records:
        role, _, text = record.partition(" ")
        if role != "kernel":
            raise ValueError(f"{where}: a frame record claimed by a process: {record}")
        if start := START.fullmatch(text):
            seq = int(start[2])
            if open_start is not None or seq != expected:
                raise ValueError(f"{where}: start of frame {seq} where frame {expected} was due: {record}")
            open_start = seq
        elif end := DONE.fullmatch(text):
            seq = int(end[2])
            if open_start != seq:
                raise ValueError(f"{where}: done of frame {seq} without its start: {record}")
            open_start = None
            expected += 1
            done.append((seq, int(end[3]), int(end[4])))
        else:
            raise ValueError(f"{where}: malformed frame record: {record}")
    if (len(done) != rule.count) if rule.exact else (len(done) < rule.count):
        raise ValueError(f"{where}: {len(done)} frames done, {'=' if rule.exact else '>='}{rule.count} expected")
    for seq, _, size in done:
        if size != rule.sizes.get(seq, rule.size):
            raise ValueError(f"{where}: frame {seq} done with {size} bytes")
    slots = tuple(slot for _, slot, _ in done[:len(rule.slots)])
    if slots != rule.slots:
        raise ValueError(f"{where}: first slots {slots}, expected {rule.slots}")


def expected_stream(case: str) -> tuple[str, ...]:
    sections = rd._sections(rd.HERE / "contract" / "expected-stream.txt")
    if case in IMGU_STOP_FAULTS:
        _, normal, failed, bitmap = IMGU_STOP_FAULTS[case]
        prefix = "worker stage imgu 1 1 "
        base = sections["imgu-pipe"]
        if base.count(prefix + normal) != 1 or base.count(prefix + "terminal 0x555555") != 1:
            raise ValueError(f"{case}: incomplete clean-stop expectation")
        replacements = {prefix + normal: prefix + failed,
                        prefix + "terminal 0x555555": prefix + f"terminal {bitmap:#x}"}
        return tuple(replacements.get(record, record) for record in base
                     if not record.startswith("worker imgu 0 ") and not record.endswith(" ipu3-imgu_0_input"))
    if case == "imgu-fw-absent":
        return ()
    if case in IMGU_START_CASES:
        base = sections["imgu-pipe"]
        first_format = next(i for i, record in enumerate(base) if record.startswith("worker fmt ipu3-imgu_1_input "))
        end_format = base.index("worker imgu 1 reqbufs input 2 1 0")
        prefix = tuple(record for record in base[:first_format] if record != "worker open ipu3-imgu_0_input")
        nodes = ("input", "parameters", "output", "viewfinder", "3a_stat")
        releases = tuple(f"worker release ipu3-imgu_1{suffix}"
                         for suffix in ("", *("_" + node for node in nodes)))
        if case == "imgu-fw-no-binary":
            return prefix + ("worker imgu 1 fmt input refused",) + releases
        subdev_failed = case == "imgu-subdev-fmt-fail"
        start_order = nodes[1:] + nodes[:1]
        active = nodes[1:] if subdev_failed else nodes
        commands = [f"worker imgu 1 reqbufs {node} 1 1 0" for node in nodes]
        for waiting, node in zip(range(4, -1, -1), start_order):
            commands.append(f"worker imgu 1 streamon {node} waiting {waiting}")
            if not waiting:
                failure = "node-start-failed input -22" if subdev_failed else "start-fail css -22"
                commands.append(f"worker stage imgu 1 1 {failure}")
            result = -22 if subdev_failed and node == "input" else 0
            commands.append(f"worker imgu 1 streamon {node} result {result}")
        commands.append("worker stage imgu 1 1 device-stop not-reached streaming=0")
        for node in active:
            commands.extend((f"worker imgu 1 returned {node} 0 error",
                             f"worker stage imgu 1 1 node-stop {node} returned 0"))
            if node == active[-1]:
                terminal = "0x550000" if subdev_failed else "0x554000"
                commands.append(f"worker stage imgu 1 1 terminal {terminal}")
            commands.append(f"worker imgu 1 streamoff {node} result 0")
        return prefix + base[first_format:end_format] + tuple(commands) + releases
    if case not in sections:
        raise ValueError(f"no stream expectation for {case}")
    return sections[case]


def _is_release(record):
    return record.split(" ")[1:2] == ["release"]


def _split_releases(records):
    ordered = tuple(r for r in records if not _is_release(r))
    return ordered, Counter(r for r in records if _is_release(r))


def _token(port: int) -> str:
    return f"rule dma-port-{port}-frames"


def check_stream(text: str, nonce: str, case: str, returncode: int) -> rd.Receipt:
    if case not in STREAM_CASES:
        raise ValueError(f"unknown stream case {case!r}")
    if returncode != 0:
        raise ValueError(f"guest failed ({returncode=})")
    if rd.KERNEL_FAULT.search(text):
        raise ValueError("kernel fault or warning report in serial log")
    lines = receipt_lines(text)
    if case == "halt-never":
        if not any(CANNOT_HALT.fullmatch(line) for line in lines):
            raise ValueError("halt-never: the driver's line 'can not be halted' is missing from the serial log")
    elif "can not be halted" in text:
        raise ValueError(f"{case}: unexpected halt failure: 'can not be halted' in the serial log")
    if case == "sensor-stop-fail":
        if not any(STOP_FAILED.fullmatch(line) for line in lines):
            raise ValueError("sensor-stop-fail: the kernel's 'disabling streaming failed (-5)' is missing")
    elif "disabling streaming failed" in text:
        raise ValueError(f"{case}: 'disabling streaming failed' in the serial log of a case whose stop succeeds")
    prefix = f"{rd.PROTOCOL} {nonce} "
    events, effects = [], []
    ended = False
    for line in lines:
        if not line.startswith("BOOK2_"):
            continue
        if NON_PRINTABLE.search(line):
            raise ValueError("control character in receipt line")
        if not line.startswith(prefix):
            raise ValueError("unexpected receipt nonce or protocol")
        if ended:
            raise ValueError("record after the effect dump")
        body = line[len(prefix):]
        if match := rd.EFFECT.fullmatch(body):
            if int(match[1]) != len(effects) + 1:
                raise ValueError("effect sequence gap or duplicate")
            if match[3] not in ROLES:
                raise ValueError("effect from an unexpected process")
            if match[2] != "1":
                raise ValueError(f"effect of instance {match[2]}: a stream case runs on instance 1")
            effects.append(f"{match[2]} {match[3]} {match[4]}")
        elif match := rd.END.fullmatch(body):
            if int(match[1]) != len(effects) or int(match[2]) != 0:
                raise ValueError("effect log count mismatch or dropped records")
            ended = True
        elif effects:
            raise ValueError(f"event after the effect dump began: {body}")
        else:
            events.append(body)
    if not ended:
        raise ValueError("missing effect dump")
    for event in events:
        if event.startswith("ERROR_"):
            raise ValueError(f"guest refused the case: {event}")
    if tuple(events) != STREAM_CASES[case].events:
        raise ValueError(f"unexpected receipt sequence for {case}: {tuple(events)}")
    records = [e.split(" ", 1)[1] for e in effects]
    halted = set()
    for record in records:
        role, _, text_ = record.partition(" ")
        if (FRAME.match(text_) or HALTED.match(text_)) and role != "kernel":
            raise ValueError(f"a DMA record claimed by a process: {record}")
        if (frame := FRAME.match(text_)) and frame[1] in halted:
            raise ValueError(f"dma port {frame[1]}: frame record after the halt: {record}")
        if halt := HALTED.match(text_):
            halted.add(halt[1])
    # A judging rule line stands where its port's frame records stand: they must be contiguous, at
    # the rule line's place among the exact lines, so each block becomes one token in the
    # comparison. The same rule line may stand again for that port: each occurrence is a block of
    # its own, the exact lines between the blocks (a frame fault's record among them) keep their
    # places, and the rule judges the blocks of each stream together, in order. A stream begins at
    # the stream-on record of the port's sensor, so every stream numbers its frames from 0. Any
    # occurrence of a judging rule may end "ends <start or done> <seq>", the last frame record of
    # its block, and every occurrence of a repeated rule but the last of its stream must: that pins
    # the exact lines after the block to that frame event. The suffix is not part of the rule's
    # identity. An ignore rule claims nothing and names no ends: it adds no token, and its port's
    # frame records, wherever they stand, are left out of the comparison.
    rules, first, ends, exact, streams = {}, {}, {}, [], Counter()
    for line in expected_stream(case):
        if line.startswith("rule "):
            suffix = ENDS.fullmatch(line)
            base, end = (suffix[1], (suffix[2], int(suffix[3]))) if suffix else (line, None)
            rule = parse_rule(base)
            if rule.ignore and end:
                raise ValueError(f"dma port {rule.port}: an ignore rule names no ends")
            if rule.port in rules:
                if rule.ignore or base != first[rule.port]:
                    raise ValueError(f"two rules for dma port {rule.port}")
                if exact[-1] == _token(rule.port):
                    raise ValueError(f"dma port {rule.port}: a rule repeated with no exact line between")
            rules[rule.port], first[rule.port] = rule, base
            if not rule.ignore:
                exact.append(_token(rule.port))
                ends.setdefault(rule.port, []).append((streams[rule.port], end))
        else:
            if (on := STREAM_ON.fullmatch(line)) and on[1] in SENSOR_PORTS:
                streams[SENSOR_PORTS[on[1]]] += 1
            exact.append(line)
    for port, marks in ends.items():
        for (stream, end), (following, _) in zip(marks, marks[1:]):
            if end is None and following == stream:
                raise ValueError(f"dma port {port}: a repeated rule without its ends before the last occurrence "
                                 "of its stream")
    judged = {port: [] for port in rules}
    blocks = {port: [] for port in rules}
    rest = []
    for record in records:
        if (on := STREAM_ON.fullmatch(record)) and SENSOR_PORTS.get(on[1]) in judged:
            judged[SENSOR_PORTS[on[1]]].append([])
        frame = FRAME.match(record.split(" ", 1)[1])
        if frame and int(frame[1]) in judged:
            # A frame record before any stream-on of its port forms a stream of its own; the comparison
            # refuses its place.
            if not judged[int(frame[1])]:
                judged[int(frame[1])].append([])
            judged[int(frame[1])][-1].append(record)
            if rules[int(frame[1])].ignore:
                continue
            if not rest or rest[-1] != _token(int(frame[1])):
                rest.append(_token(int(frame[1])))
                blocks[int(frame[1])].append([])
            blocks[int(frame[1])][-1].append(record)
        else:
            rest.append(record)
    if _split_releases(rest) != _split_releases(exact):
        raise ValueError(f"unexpected effect records for {case}: {tuple(rest)}")
    # The comparison takes the releases as a multiset; the worker still releases its nodes only after its
    # last other record.
    released = False
    for record in records:
        if record.partition(" ")[0] != "worker":
            continue
        if _is_release(record):
            released = True
        elif released:
            raise ValueError(f"worker record after a release for {case}: {record}")
    # The comparison matched each port's blocks to its occurrences, in order.
    for port, marks in ends.items():
        for block, (_, end) in zip(blocks[port], marks, strict=True):
            if end is None:
                continue
            last = block[-1].split(" ", 1)[1]
            match = START.fullmatch(last) if end[0] == "start" else DONE.fullmatch(last)
            if match is None or int(match[2]) != end[1]:
                raise ValueError(f"dma port {port}: a block ends with {block[-1]}, expected {end[0]} {end[1]}")
    for port, rule in rules.items():
        # A port with no stream at all is judged as one empty stream.
        for stream in judged[port] or [[]]:
            judge_rule(rule, stream)
    return rd.Receipt(tuple(events), tuple(effects), ())


RGB_ROLES = ("supervisor", "helper", "kernel")
IMGU_FRAME = re.compile(r"imgu ([0-9]+) frame ([0-9]+) out=([0-9]+) vf=(\S+) stat=([0-9]+)")
IMGU_FRAMES_RULE = re.compile(r"rule imgu pipe ([0-9]+) frames >=([0-9]+) <=([0-9]+) vf=(\S+)")
STREAM_CTRL_RULE = re.compile(r"rule streaming ctrl (\S+) (\S+) first (\S+)")
NODE_STOP_RET_RULE = re.compile(
    r"rule imgu pipe ([0-9]+) node-stop-returned ([a-z0-9_,]+) ([0-9]+)\.\.([0-9]+) viewfinder ([0-9]+) terminal (0x[0-9a-f]+)")
CIO2_RET_RULE = re.compile(r"rule cio2 port ([0-3]) gen ([0-9]+) buffers-returned ([0-9]+)\.\.([0-9]+) error")
CLOSE_STOP_RULE = re.compile(
    r"rule close-stop imgu-terminal (0x[0-9a-f]+)(?: cio2-terminal (0x[0-9a-f]+))?( allow-dma)?")


@dataclass(frozen=True)
class _ImgUFrameRule:
    pipe: int
    min_frames: int
    max_frames: int
    vf: str


@dataclass(frozen=True)
class _StreamingCtrlRule:
    entity: str
    ranges: dict[str, tuple[int, int]]
    firsts: dict[str, int]


@dataclass(frozen=True)
class _NodeStopReturnedRule:
    pipe: int
    queued_nodes: tuple[str, ...]
    lo: int
    hi: int
    vf_count: int
    terminal: str


@dataclass(frozen=True)
class _Cio2ReturnedRule:
    port: int
    gen: int
    lo: int
    hi: int


@dataclass(frozen=True)
class _CloseStopRule:
    imgu_terminal: str
    cio2_terminal: str | None
    allow_dma: bool


def _parse_ctrl_ranges(spec: str) -> dict[str, tuple[int, int]]:
    out = {}
    for part in spec.split(","):
        cid, bounds = part.split("=", 1)
        lo, hi = bounds.split("..", 1)
        out[cid] = (int(lo), int(hi))
    return out


def _parse_ctrl_firsts(spec: str) -> dict[str, int]:
    out = {}
    for part in spec.split(","):
        cid, val = part.split("=", 1)
        out[cid] = int(val)
    return out


def _parse_rgb_item(line: str):
    if not line.startswith("rule "):
        return line
    if m := IMGU_FRAMES_RULE.fullmatch(line):
        return _ImgUFrameRule(int(m[1]), int(m[2]), int(m[3]), m[4])
    if m := STREAM_CTRL_RULE.fullmatch(line):
        return _StreamingCtrlRule(m[1], _parse_ctrl_ranges(m[2]), _parse_ctrl_firsts(m[3]))
    if m := NODE_STOP_RET_RULE.fullmatch(line):
        return _NodeStopReturnedRule(int(m[1]), tuple(m[2].split(",")), int(m[3]), int(m[4]), int(m[5]), m[6])
    if m := CIO2_RET_RULE.fullmatch(line):
        return _Cio2ReturnedRule(int(m[1]), int(m[2]), int(m[3]), int(m[4]))
    if m := CLOSE_STOP_RULE.fullmatch(line):
        return _CloseStopRule(m[1], m[2], bool(m[3]))
    return parse_rule(line)


def expected_rgb(case: str) -> tuple[str, ...]:
    if case not in rd.RGB_CASES:
        raise ValueError(f"unknown RGB case {case!r}")
    sections = rd._sections(rd.HERE / "contract" / "expected-stream.txt")
    if case not in sections:
        raise ValueError(f"no RGB expectation for {case!r}")
    return sections[case]


def _judge_imgu_frames(rule: _ImgUFrameRule, records: list[str]) -> None:
    if len(records) < rule.min_frames or len(records) > rule.max_frames:
        raise ValueError(f"imgu pipe {rule.pipe}: {len(records)} frames, expected {rule.min_frames}..{rule.max_frames}")
    for expected_seq, record in enumerate(records, 1):
        role, _, text = record.partition(" ")
        if role != "kernel":
            raise ValueError(f"imgu pipe {rule.pipe}: frame record claimed by {role!r}: {record}")
        m = IMGU_FRAME.fullmatch(text)
        if m is None or int(m[1]) != rule.pipe or int(m[2]) != expected_seq or int(m[3]) != expected_seq or \
                m[4] != rule.vf or int(m[5]) != expected_seq:
            raise ValueError(f"imgu pipe {rule.pipe}: unexpected frame record {record!r} at seq {expected_seq}")


def _judge_streaming_ctrl(rule: _StreamingCtrlRule, records: list[str]) -> None:
    seen_first = {}
    prefix = f"ctrl {rule.entity} "
    for record in records:
        role, _, text = record.partition(" ")
        if role != "helper" or not text.startswith(prefix):
            raise ValueError(f"streaming ctrl: invalid record {record!r}")
        item = text[len(prefix):]
        if "," in item or "=" not in item:
            raise ValueError(f"streaming ctrl: malformed control {record!r}")
        cid, raw = item.split("=", 1)
        if cid not in rule.ranges:
            raise ValueError(f"streaming ctrl: unlisted control {cid} in {record!r}")
        val = int(raw)
        lo, hi = rule.ranges[cid]
        if val < lo or val > hi:
            raise ValueError(f"streaming ctrl: {cid}={val} outside {lo}..{hi}")
        seen_first.setdefault(cid, val)
    for cid, want in rule.firsts.items():
        if cid not in seen_first:
            raise ValueError(f"streaming ctrl: missing required control {cid}={want}")
        if seen_first[cid] != want:
            raise ValueError(f"streaming ctrl: first {cid}={seen_first[cid]}, expected {want}")


def _judge_window(rules: list, records: list[str]) -> None:
    dma_rules = {r.port: r for r in rules if isinstance(r, Rule)}
    imgu_rules = {r.pipe: r for r in rules if isinstance(r, _ImgUFrameRule)}
    ctrl_rules = {r.entity: r for r in rules if isinstance(r, _StreamingCtrlRule)}
    dma_recs = {p: [] for p in dma_rules}
    imgu_recs = {p: [] for p in imgu_rules}
    ctrl_recs = {e: [] for e in ctrl_rules}
    for record in records:
        role, _, text = record.partition(" ")
        if m := FRAME.match(text):
            port = int(m[1])
            if port in dma_recs:
                dma_recs[port].append(record)
                continue
        if m := IMGU_FRAME.match(text):
            pipe = int(m[1])
            if pipe in imgu_recs:
                imgu_recs[pipe].append(record)
                continue
        if text.startswith("ctrl "):
            parts = text.split(" ", 2)
            if len(parts) == 3 and parts[1] in ctrl_recs:
                ctrl_recs[parts[1]].append(record)
                continue
        raise ValueError(f"unexpected record inside streaming window: {record!r}")
    for port, rule in dma_rules.items():
        judge_rule(rule, dma_recs[port])
    for pipe, rule in imgu_rules.items():
        _judge_imgu_frames(rule, imgu_recs[pipe])
    for entity, rule in ctrl_rules.items():
        _judge_streaming_ctrl(rule, ctrl_recs[entity])


def check_rgb_effects(case: str, records: list[str]) -> None:
    for record in records:
        role, _, _ = record.partition(" ")
        if role not in RGB_ROLES:
            raise ValueError(f"{case}: effect from unexpected role {role!r}: {record}")
    parsed = [_parse_rgb_item(line) for line in expected_rgb(case)]
    window_types = (Rule, _ImgUFrameRule, _StreamingCtrlRule)
    segments = []
    i = 0
    while i < len(parsed):
        item = parsed[i]
        if isinstance(item, window_types):
            win = []
            while i < len(parsed) and isinstance(parsed[i], window_types):
                win.append(parsed[i])
                i += 1
            segments.append(("window", win))
        elif isinstance(item, str) and item.startswith("helper release "):
            rels = []
            while i < len(parsed) and isinstance(parsed[i], str) and parsed[i].startswith("helper release "):
                rels.append(parsed[i])
                i += 1
            segments.append(("releases", rels))
        else:
            segments.append(("item", item))
            i += 1

    fused = []
    idx = 0
    while idx < len(segments):
        kind, payload = segments[idx]
        if kind == "item" and isinstance(payload, _CloseStopRule):
            rels = []
            if idx + 1 < len(segments) and segments[idx + 1][0] == "releases":
                rels = segments[idx + 1][1]
                idx += 1
            fused.append(("close_stop", (payload, rels)))
        else:
            fused.append((kind, payload))
        idx += 1

    pos = 0
    for kind, payload in fused:
        if kind == "releases":
            end = pos + len(payload)
            if Counter(records[pos:end]) != Counter(payload):
                raise ValueError(f"{case}: helper release mismatch near index {pos}: {records[pos:end]}")
            pos = end
        elif kind == "window":
            ctrl_entities = {r.entity for r in payload if isinstance(r, _StreamingCtrlRule)}
            start = pos
            while pos < len(records):
                _, _, text = records[pos].partition(" ")
                in_dma = bool(FRAME.match(text)) and any(isinstance(r, Rule) and r.port == int(FRAME.match(text)[1]) for r in payload)
                in_imgu = bool(IMGU_FRAME.match(text)) and any(isinstance(r, _ImgUFrameRule) and r.pipe == int(IMGU_FRAME.match(text)[1]) for r in payload)
                in_ctrl = text.startswith("ctrl ") and len(text.split(" ", 2)) == 3 and text.split(" ", 2)[1] in ctrl_entities
                if not (in_dma or in_imgu or in_ctrl):
                    break
                pos += 1
            _judge_window(payload, records[start:pos])
        elif kind == "close_stop":
            item, expected_rels = payload
            chunk = records[pos:]
            releases = [r for r in chunk if r.startswith("helper release ")]
            non_releases = [r for r in chunk if not r.startswith("helper release ")]
            if Counter(releases) != Counter(expected_rels):
                raise ValueError(f"{case}: close-stop helper release mismatch: got {releases!r}")
            for rec in non_releases:
                role, _, text = rec.partition(" ")
                if any(tok in text for tok in ("streamoff", "reqbufs", "streamon", "unsubscribe", "ctrl ", "fmt ", "sel ", "link ")):
                    raise ValueError(f"{case}: forbidden ioctl record during close-stop: {rec!r}")
                if role == "kernel":
                    if not (item.allow_dma and (FRAME.match(text) or HALTED.match(text) or IMGU_FRAME.match(text))):
                        raise ValueError(f"{case}: unexpected kernel record during close-stop: {rec!r}")
                elif role != "helper":
                    raise ValueError(f"{case}: unexpected role during close-stop: {rec!r}")
            if f"helper stage imgu 1 1 terminal {item.imgu_terminal}" not in non_releases:
                raise ValueError(f"{case}: close-stop missing terminal {item.imgu_terminal}")
            if item.cio2_terminal and f"helper stage cio2 0 1 terminal {item.cio2_terminal}" not in non_releases:
                raise ValueError(f"{case}: close-stop missing CIO2 terminal {item.cio2_terminal}")
            pos = len(records)
        else:
            item = payload
            if isinstance(item, _NodeStopReturnedRule):
                end = pos + 16
                chunk = records[pos:end]
                if len(chunk) != 16:
                    raise ValueError(f"{case}: incomplete node-stop-returned sequence")
                nodes = ("output", "viewfinder", "parameters", "3a_stat", "input")
                queued_val = None
                c = 0
                for node in nodes:
                    m_ret = re.fullmatch(rf"helper imgu {item.pipe} returned {node} ([0-9]+) error", chunk[c])
                    m_stp = re.fullmatch(rf"helper stage imgu {item.pipe} 1 node-stop {node} returned ([0-9]+)", chunk[c + 1])
                    if m_ret is None or m_stp is None or m_ret[1] != m_stp[1]:
                        raise ValueError(f"{case}: mismatched stop counts for {node}: {chunk[c:c+2]}")
                    cnt = int(m_ret[1])
                    if node in item.queued_nodes:
                        if cnt < item.lo or cnt > item.hi or (queued_val is not None and cnt != queued_val):
                            raise ValueError(f"{case}: unexpected queued stop count {cnt} on {node}")
                        queued_val = cnt
                    elif cnt != item.vf_count:
                        raise ValueError(f"{case}: expected count {item.vf_count} on {node}, got {cnt}")
                    c += 2
                    if node == "input":
                        if chunk[c] != f"helper stage imgu {item.pipe} 1 terminal {item.terminal}":
                            raise ValueError(f"{case}: unexpected terminal {chunk[c]!r}")
                        c += 1
                    if chunk[c] != f"helper imgu {item.pipe} streamoff {node} result 0":
                        raise ValueError(f"{case}: unexpected streamoff record {chunk[c]!r}")
                    c += 1
                pos = end
            elif isinstance(item, _Cio2ReturnedRule):
                if pos >= len(records):
                    raise ValueError(f"{case}: missing buffers-returned record")
                m = re.fullmatch(rf"helper stage cio2 {item.port} {item.gen} buffers-returned ([0-9]+) error", records[pos])
                if m is None or not (item.lo <= int(m[1]) <= item.hi):
                    raise ValueError(f"{case}: unexpected buffers-returned record {records[pos]!r}")
                pos += 1
            else:
                if pos >= len(records) or records[pos] != item:
                    got = records[pos] if pos < len(records) else "<eof>"
                    raise ValueError(f"{case}: unexpected record at {pos + 1}: got {got!r}, expected {item!r}")
                pos += 1
    if pos != len(records):
        raise ValueError(f"{case}: unexpected trailing records starting at {records[pos]!r}")
