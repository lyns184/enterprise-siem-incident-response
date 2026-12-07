"""Generate synthetic analyzer inputs with reserved addresses and training labels."""

import argparse
import json
from pathlib import Path


def write_samples(directory):
    directory.mkdir(parents=True, exist_ok=True)
    alert = {
        "timestamp": "2026-12-06T15:00:04.250000+0700",
        "host": "sample-dmz", "event_type": "alert", "direction": "to_server",
        "src_ip": "198.51.100.42", "src_port": 51042,
        "dest_ip": "192.0.2.20", "dest_port": 8080, "proto": "TCP",
        "alert": {"signature_id": 1000001, "signature": "Synthetic training marker",
                  "action": "allowed"},
    }
    http = {**alert, "timestamp": "2026-12-06T08:00:04.250000Z", "event_type": "http",
            "http": {"url": "/training-marker"}}
    del http["alert"]
    windows = {"events": [
        {"System": {"EventID": 4625, "SystemTime": "2026-12-06T08:00:01Z", "Computer": "sample-win"},
         "EventData": {"IpAddress": "::ffff:198.51.100.42", "IpPort": "51043", "LogonType": "3"}}
    ]}
    fixtures = {
        "eve.jsonl": "\n".join((json.dumps(alert), json.dumps(http), json.dumps(alert), '{"timestamp":')),
        "windows.csv": "\n".join((
            "TimeCreated,Id,MachineName,IpAddress,IpPort,LogonType",
            "2026-12-06T02:59:58-05:00,4625,sample-win,198.51.100.42,51040,3",
            "2026-12-06T08:00:03Z,4624,sample-win,198.51.100.42,51041,3",
        )),
        "windows.json": json.dumps(windows, indent=2),
        "auth.log": "\n".join((
            "Dec  6 15:00:00 sample-linux sshd[1000]: Failed password for invalid user "
            "training-user from 198.51.100.42 port 51044 ssh2",
            "2026-12-06T08:00:02Z sample-linux sshd[1001]: Accepted publickey for "
            "training-user from 203.0.113.25 port 51045 ssh2",
        )),
        "pfsense.log": "\n".join((
            "<134>1 2026-12-06T07:59:57Z sample-fw filterlog 12 - - "
            "4,,,1000000103,em0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,198.51.100.42,192.0.2.20,51040,22,0,S",
            "2026-12-06T08:00:05Z sample-fw filterlog: "
            "5,,,1000000104,em1,match,pass,out,6,0x00,0x00000,64,UDP,17,72,2001:db8::1,2001:db8::2,51046,53,52",
        )),
    }
    for name in fixtures:
        if (directory / name).exists():
            raise FileExistsError(f"Choose a new sample directory; {name} already exists")
    for name, text in fixtures.items():
        with (directory / name).open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(text + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        write_samples(args.out_dir)
    except OSError as error:
        parser.exit(2, f"Sample generation error: {error}\n")


if __name__ == "__main__":
    main()
