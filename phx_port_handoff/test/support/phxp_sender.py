"""One-shot PHXP sender, isolated from the receiving BEAM VM.

Report the OS PID and an ephemeral loopback port, then read the PHXP endpoint
from stdin. Only this process accepts and delivers the client descriptor.
"""

import argparse
import array
import os
import signal
import socket
import struct
import sys


SEQPACKET = sys.platform == "linux"


def frame(kind, connection_id=b"\0" * 16, sni=b""):
    return (
        struct.pack(
            "!4sBBH16sIQHH", b"PHXP", 1, kind, 0, connection_id, 0, 0, len(sni), 0
        )
        + sni
    )


def write_frame(control, packet):
    if SEQPACKET:
        if control.send(packet) != len(packet):
            raise RuntimeError("partial PHXP packet")
    else:
        control.sendall(packet)


def read_reply(control):
    if SEQPACKET:
        return control.recv(513)

    reply = b""
    while len(reply) < 40:
        data = control.recv(40 - len(reply))
        if not data:
            raise RuntimeError("PHXP reply closed before its complete header")
        reply += data
    return reply


def parse_reply(reply):
    if len(reply) != 40:
        raise RuntimeError(f"unexpected PHXP reply length {len(reply)}")
    magic, version, kind, _flags, conn_id, _peeked, _ts, _plen, reason = struct.unpack(
        "!4sBBH16sIQHH", reply
    )
    if magic != b"PHXP" or version != 1:
        raise RuntimeError("malformed PHXP reply header")
    return kind, conn_id, reason


def send_handoff_packet(control, packet, fds):
    if fds:
        rights = array.array("i", fds)
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)]
    else:
        ancillary = []
    sent = control.sendmsg([packet], ancillary)
    if sent <= 0 or (SEQPACKET and sent != len(packet)):
        raise RuntimeError("incomplete descriptor-bearing PHXP send")
    if sent < len(packet):
        control.sendall(packet[sent:])


def hand_off(accepted, path, mode="normal", connection_id=None):
    control_type = socket.SOCK_SEQPACKET if SEQPACKET else socket.SOCK_STREAM
    if connection_id is None:
        connection_id = os.urandom(16)

    with socket.socket(socket.AF_UNIX, control_type) as control:
        control.settimeout(2)
        control.connect(path)
        write_frame(control, frame(1))
        if read_reply(control) != frame(2):
            raise RuntimeError("PHXP receiver did not return READY")

        packet = frame(3, connection_id, b"localhost")
        if mode == "zero_fds":
            send_handoff_packet(control, packet, [])
        elif mode == "unix_fd":
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                send_handoff_packet(control, packet, [left.fileno()])
            finally:
                left.close()
                right.close()
        else:
            send_handoff_packet(control, packet, [accepted.fileno()])

        if mode == "drop_after_handoff":
            return ("SENT_AND_CLOSED", connection_id, 0)

        kind, reply_id, reason = parse_reply(read_reply(control))
        if reply_id != connection_id:
            raise RuntimeError("PHXP reply connection_id mismatch")
        if kind == 4:
            return ("ADOPTED", connection_id, 0)
        if kind == 5:
            return ("REJECTED", connection_id, reason)
        raise RuntimeError(f"unexpected PHXP reply message type {kind}")


def parse_args(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--mode",
        choices=["normal", "drop_after_handoff", "zero_fds", "unix_fd"],
        default="normal",
    )
    parser.add_argument("--connection-id", default=None)
    return parser.parse_args(argv)


def main():
    args = parse_args(sys.argv[1:])
    connection_id = bytes.fromhex(args.connection_id) if args.connection_id else None

    # Independent of BEAM timers, including while waiting for the parent.
    signal.alarm(15)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(10)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        print(f"READY {os.getpid()} {listener.getsockname()[1]}", flush=True)

        path = sys.stdin.readline().rstrip("\n")
        if not path:
            raise RuntimeError("parent closed before supplying a PHXP endpoint")

        if args.mode in ("zero_fds", "unix_fd"):
            status, _cid, reason = hand_off(
                None, path, mode=args.mode, connection_id=connection_id
            )
        else:
            accepted, _ = listener.accept()
            with accepted:
                # SCM_RIGHTS shares the open file description. Never change these
                # flags after delivery, and close without shutdown after delivery.
                accepted.setblocking(True)
                status, _cid, reason = hand_off(
                    accepted, path, mode=args.mode, connection_id=connection_id
                )

    if status == "REJECTED":
        print(f"REJECTED {reason}", flush=True)
    else:
        print(status, flush=True)


if __name__ == "__main__":
    main()
