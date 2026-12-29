#!/usr/bin/env python3
"""Collects kNET's battery readings for knet.2203.fyi/#battery.

A radio beside kNET asks it for battery voltage and temperature once an hour.
kNET's answer shows up, scrambled, in Colorado Mesh's public packet feed. The
radio asks with the guest key in api/shared-guest/key, so this script can use
that same key to read the answer. It adds the outside temperature from the
weather station at Kremmling's airport (20V) and saves one line per reading.

Usage: collect.py readings.csv [hours to look back]
"""
import csv
import hashlib
import hmac
import io
import json
import os
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

NODE = '8622031cdef3f9a616720bdf26596403d9088a8eebeef72b652bd7882fbe23eb'  # kNET
MAP = 'https://map.meshcore.coloradomesh.org/api/v1'
WEATHER = 'https://mesonet.agron.iastate.edu/cgi-bin/request/asos.py'
KREMMLING = ZoneInfo('America/Denver')
KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'api', 'shared-guest', 'key')
HEADER = ['time', 'volts', 'board_f', 'outside_f']
P = 2 ** 255 - 19


def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'knet-battery-log (knet.2203.fyi)'})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode('utf-8')


def shared_secret(seed_hex, their_public_hex):
    """MeshCore's key exchange: Ed25519 keys turned into an X25519 exchange."""
    scalar = hashlib.sha512(bytes.fromhex(seed_hex)).digest()[:32]
    y = int.from_bytes(bytes.fromhex(their_public_hex), 'little') & ((1 << 255) - 1)
    u = (1 + y) * pow(1 - y, P - 2, P) % P
    return X25519PrivateKey.from_private_bytes(scalar).exchange(
        X25519PublicKey.from_public_bytes(u.to_bytes(32, 'little')))


def unscramble(raw_hex, secret, our_public_hex, their_public_hex):
    """The answer inside a reply packet, or None if it isn't from kNET to our key."""
    raw = bytes.fromhex(raw_hex)
    if len(raw) < 20 or (len(raw) - 4) % 16:
        return None
    if raw[0] != int(our_public_hex[:2], 16) or raw[1] != int(their_public_hex[:2], 16):
        return None
    if hmac.new(secret, raw[4:], hashlib.sha256).digest()[:2] != raw[2:4]:
        return None
    d = Cipher(algorithms.AES(secret[:16]), modes.ECB()).decryptor()
    return d.update(raw[4:]) + d.finalize()


def read_answer(plain):
    """(volts, board temperature in F or None) from an answer, or None."""
    body = plain[4:]  # the first four bytes say which question this answers
    volts = board = None
    if body[:2] == b'\x01\x74':  # telemetry: voltage, then temperature
        i = 0
        while i + 4 <= len(body) and body[i] == 1 and body[i + 1] in (0x74, 0x67):
            value = body[i + 2:i + 4]
            if body[i + 1] == 0x74:
                volts = int.from_bytes(value, 'big') / 100
            else:
                board = int.from_bytes(value, 'big', signed=True) / 10 * 9 / 5 + 32
            i += 4
    elif len(body) >= 56:  # status: voltage only
        volts = int.from_bytes(body[:2], 'little') / 1000
    if volts is None or not 2.5 <= volts <= 4.5:
        return None
    return volts, board


def new_readings(hours, node=NODE, get=fetch):
    key = json.load(open(KEY_FILE))
    secret = shared_secret(key['private_key'], node)
    since = int((datetime.now(timezone.utc) - timedelta(hours=hours)).timestamp() * 1000)
    found, cursor = [], None
    for _ in range(40):
        q = {'iata': 'EGE', 'payloadType': 1, 'limit': 200, 'since': since}
        if cursor:
            q['pageCursor'] = cursor
        page = json.loads(get(MAP + '/packets?' + urllib.parse.urlencode(q)))
        for p in page.get('items') or []:
            source = ((p.get('latestObserver') or {}).get('resolvedSource') or {}).get('nodes') or []
            if source and node not in [n.get('publicKey') for n in source]:
                continue  # known to be from another repeater
            packet = json.loads(get(MAP + '/packets/' + p['packetHash']))
            plain = unscramble(packet.get('rawPayload') or '', secret, key['public_key'], node)
            answer = plain and read_answer(plain)
            if answer:
                when = datetime.fromtimestamp(packet['firstHeardAt'] / 1000, KREMMLING).replace(tzinfo=None)
                found.append([when, answer[0], answer[1], None])
        cursor = page.get('nextPageCursor')
        if not cursor or not page.get('hasMore'):
            break
    return found


def load(path):
    rows = []
    if os.path.exists(path):
        for c in csv.reader(open(path)):
            try:
                rows.append([datetime.strptime(c[0], '%Y-%m-%d %H:%M'), float(c[1])] +
                            [float(x) if x else None for x in (c[2], c[3])])
            except (ValueError, IndexError):
                pass
    return rows


def merge(rows, new):
    """One line per poll: a repeat within 10 minutes only fills in what was missing."""
    for r in sorted(new, key=lambda r: r[0]):
        r[0] = r[0].replace(second=0, microsecond=0)
        near = [o for o in rows if abs(o[0] - r[0]) <= timedelta(minutes=10)]
        if not near:
            rows.append(r)
        elif near[0][2] is None and r[2] is not None:
            near[0][1], near[0][2] = r[1], r[2]
    rows.sort(key=lambda r: r[0])
    return rows


def add_outside(rows, get=fetch):
    """Fill in the airport's temperature, from the report nearest each reading."""
    now = datetime.now(KREMMLING).replace(tzinfo=None)
    todo = [r for r in rows if r[3] is None and now - r[0] < timedelta(days=5)]
    if not todo:
        return
    a, b = min(r[0] for r in todo) - timedelta(days=1), now + timedelta(days=1)
    text = get(WEATHER + '?' + urllib.parse.urlencode({
        'station': '20V', 'data': 'tmpf', 'tz': 'America/Denver', 'format': 'onlycomma',
        'latlon': 'no', 'elev': 'no', 'missing': 'empty', 'trace': 'T', 'direct': 'no', 'report_type': 3,
        'year1': a.year, 'month1': a.month, 'day1': a.day, 'year2': b.year, 'month2': b.month, 'day2': b.day}))
    reports = []
    for c in csv.reader(io.StringIO(text)):
        try:
            reports.append((datetime.strptime(c[1], '%Y-%m-%d %H:%M'), float(c[2])))
        except (ValueError, IndexError):
            pass
    for r in todo:
        best = min(reports, key=lambda w: abs(w[0] - r[0]), default=None)
        if best and abs(best[0] - r[0]) <= timedelta(minutes=45):
            r[3] = best[1]


def save(path, rows):
    def number(x, places):
        return '' if x is None else f'{round(x, places) + 0.0:.{places}f}'  # + 0.0 turns -0 into 0

    with open(path, 'w', newline='') as f:
        w = csv.writer(f, lineterminator='\n')
        w.writerow(HEADER)
        for r in rows:
            w.writerow([r[0].strftime('%Y-%m-%d %H:%M'), number(r[1], 2), number(r[2], 0), number(r[3], 0)])


def main():
    path = sys.argv[1]
    hours = float(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2] else 6
    rows = load(path)
    before = len(rows)
    try:
        rows = merge(rows, new_readings(hours))
    except OSError as e:
        print('::warning::The packet feed did not answer, so nothing was collected this time:', e)
    try:
        add_outside(rows)
    except OSError as e:
        print('::warning::The weather record did not answer. The next run fills it in:', e)
    save(path, rows)
    print(f'{len(rows) - before} new readings, {len(rows)} in all.')


if __name__ == '__main__':
    main()
