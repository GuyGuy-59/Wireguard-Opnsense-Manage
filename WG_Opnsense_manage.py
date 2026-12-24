#!/usr/bin/env python3
"""Manage WireGuard servers and clients on OPNsense through its REST API."""
import argparse
import ipaddress
import json
import os
import sys

import requests
import urllib3

TIMEOUT = 15


class OPNsenseError(Exception):
    """Raised when the API cannot be reached or returns an error."""


class OPNsenseWG:
    def __init__(self, target, key, secret, verify=False, timeout=TIMEOUT):
        self.base = f"https://{target}/api/wireguard"
        self.session = requests.Session()
        self.session.auth = (key, secret)
        self.session.verify = verify
        self.timeout = timeout

    # ---------- HTTP helpers ----------
    def _request(self, method, path, payload=None):
        try:
            r = self.session.request(
                method, f"{self.base}/{path}", json=payload, timeout=self.timeout
            )
        except requests.RequestException as e:
            raise OPNsenseError(f"Request failed: {e}") from e
        if r.status_code != 200:
            raise OPNsenseError(f"HTTP {r.status_code}: {r.text}")
        try:
            return r.json()
        except ValueError:
            return {"response": r.text}

    def _get(self, path):
        return self._request("GET", path)

    def _post(self, path, payload=None):
        return self._request("POST", path, {} if payload is None else payload)

    # ---------- Servers ----------
    def get_servers(self):
        return self._get("server/searchServer/")

    def get_server(self, uuid):
        return self._get(f"server/getServer/{uuid}")

    def create_server(self, name, tunnel_address, port):
        _validate_network(tunnel_address)
        keys = self._get("server/key_pair/")
        server = {
            "server": {
                "carp_depend_on": "",
                "disableroutes": "0",
                "dns": "",
                "enabled": "1",
                "gateway": "",
                "mtu": "",
                "name": name,
                "peers": "",
                "port": str(port),
                "privkey": keys["privkey"],
                "pubkey": keys["pubkey"],
                "tunneladdress": tunnel_address,
            }
        }
        return self._post("server/addServer/", server)

    def delete_server(self, uuid):
        self.get_server(uuid)  # raises if it does not exist
        return self._post(f"server/delServer/{uuid}")

    # ---------- Service ----------
    def get_state(self):
        return self._get("general/getStatus")

    def reconfigure(self):
        return self._post("service/reconfigure")

    # ---------- Clients ----------
    def get_clients(self):
        return self._get("client/searchClient/")

    def get_client(self, uuid):
        return self._get(f"client/getClient/{uuid}")

    def create_client(self, name, pubkey, tunnel_address):
        network = _validate_network(tunnel_address)
        rows = self.get_clients()["rows"]
        if name in (c["name"] for c in rows):
            raise OPNsenseError(
                f"Client '{name}' already exists. Valid for OPNsense but not "
                "recommended; use the WebGUI if intended."
            )
        overlapping = _overlapping_networks(
            (c["tunneladdress"] for c in rows), network
        )
        if overlapping:
            raise OPNsenseError(
                f"Address {network} overlaps with existing tunnels "
                f"({', '.join(map(str, overlapping))}). Use the WebGUI if intended."
            )
        client = {
            "client": {
                "enabled": "1",
                "name": name,
                "pubkey": pubkey,
                "tunneladdress": tunnel_address,
                "keepalive": "25",
            }
        }
        return self._post("client/addClient/", client)

    def delete_client(self, name, uuid):
        client = self.get_client(uuid)["client"]
        if client["name"] != name:
            raise OPNsenseError(
                f"Client UUID {uuid} is named '{client['name']}', not '{name}'."
            )
        return self._post(f"client/delClient/{uuid}")

    def enable_client(self, server_name, server_uuid, peer_name, peer_uuid):
        server = self.get_server(server_uuid)["server"]
        client = self.get_client(peer_uuid)["client"]
        if server["name"] != server_name:
            raise OPNsenseError(f"Server UUID {server_uuid} is not '{server_name}'.")
        if client["name"] != peer_name:
            raise OPNsenseError(f"Client UUID {peer_uuid} is not '{peer_name}'.")
        selected = [p for p, v in server["peers"].items() if v["selected"]]
        if peer_uuid not in selected:
            selected.append(peer_uuid)
        return self._post(
            f"server/setServer/{server_uuid}", {"server": {"peers": ",".join(selected)}}
        )


def _validate_network(address):
    try:
        return ipaddress.ip_network(address, strict=False)
    except ValueError as e:
        raise OPNsenseError(f"Tunnel address '{address}' is not valid.") from e


def _overlapping_networks(entries, network):
    found = []
    for entry in entries:
        for part in filter(None, (p.strip() for p in entry.split(","))):
            try:
                other = ipaddress.ip_network(part, strict=False)
            except ValueError:
                continue
            if other.version == network.version and other.overlaps(network):
                found.append(other)
    return found


# CLI name -> (method name, number of required -d arguments)
MODULES = {
    "GetClients": ("get_clients", 0),
    "CreateClient": ("create_client", 3),
    "EnableClient": ("enable_client", 4),
    "DeleteClient": ("delete_client", 2),
    "GetServers": ("get_servers", 0),
    "CreateServer": ("create_server", 3),
    "DeleteServer": ("delete_server", 1),
    "GetState": ("get_state", 0),
    "Reconfigure": ("reconfigure", 0),
}


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("-t", "--target", required=True, help="OPNsense IP or domain")
    p.add_argument(
        "--key",
        default=os.environ.get("OPNSENSE_KEY"),
        help="API key (or env OPNSENSE_KEY). See "
        "https://docs.opnsense.org/development/how-tos/api.html",
    )
    p.add_argument(
        "--secret",
        default=os.environ.get("OPNSENSE_SECRET"),
        help="API secret (or env OPNSENSE_SECRET; preferred, keeps it out of shell history)",
    )
    p.add_argument("-M", "--module", required=True, choices=MODULES, help="Module to run")
    p.add_argument("-d", "-D", "--data", nargs="+", default=[], help="Module arguments")
    p.add_argument(
        "--verify-tls",
        action="store_true",
        help="Verify the TLS certificate (disabled by default: self-signed certs)",
    )
    args = p.parse_args(argv)
    if not args.key or not args.secret:
        p.error("--key/--secret (or OPNSENSE_KEY/OPNSENSE_SECRET) are required")
    expected = MODULES[args.module][1]
    if len(args.data) != expected:
        p.error(f"{args.module} expects {expected} value(s) after -d, got {len(args.data)}")
    return args


def main(argv=None):
    args = parse_args(argv)
    if not args.verify_tls:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    api = OPNsenseWG(args.target, args.key, args.secret, verify=args.verify_tls)
    try:
        result = getattr(api, MODULES[args.module][0])(*args.data)
    except OPNsenseError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=4))
    return 0


if __name__ == "__main__":
    sys.exit(main())
