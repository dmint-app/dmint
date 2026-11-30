"""Explicit SSRF edge-encoding vector table (M-02).

Pins the accepted/rejected classification for legacy IPv4 notations,
IPv4-mapped IPv6 literals, Teredo/6to4 embedded addresses, IPv6 private
ranges, and cloud metadata hostnames.
"""

from __future__ import annotations

import ipaddress
import unittest

from dmint.mcp.errors import MCPConfigurationError
from dmint.mcp.ssrf import is_private_or_metadata_ip, validate_mcp_url

OBFUSCATED_IPV4_VECTORS: tuple[tuple[str, str], ...] = (
    ("https://2130706433/mcp", "decimal 127.0.0.1"),
    ("https://2886729729/mcp", "decimal 172.16.0.1"),
    ("https://0177.0.0.1/mcp", "octal 127.0.0.1"),
    ("https://0251.0376.0251.0376/mcp", "octal 169.254.169.254"),
    ("https://0x7f.0.0.1/mcp", "hex 127.0.0.1"),
    ("https://0xa9.0xfe.0xa9.0xfe/mcp", "hex 169.254.169.254"),
    ("https://0x7f000001/mcp", "dword 127.0.0.1"),
    ("https://0xA9FEA9FE/mcp", "dword 169.254.169.254"),
    ("https://127.1/mcp", "short 127.0.0.1"),
    ("https://169.16689662/mcp", "short 169.254.169.254"),
    ("https://10.1/mcp", "short 10.0.0.1"),
)

IPV6_VECTORS: tuple[tuple[str, str], ...] = (
    ("https://[::ffff:127.0.0.1]/mcp", "IPv4-mapped loopback"),
    ("https://[::ffff:169.254.169.254]/mcp", "IPv4-mapped metadata"),
    ("https://[::ffff:10.0.0.1]/mcp", "IPv4-mapped private"),
    ("https://[fc00::1]/mcp", "IPv6 unique-local"),
    ("https://[fd00::1]/mcp", "IPv6 unique-local"),
    ("https://[fe80::1]/mcp", "IPv6 link-local"),
    ("https://[2001:0:4136:e378:8000:63bf:80ff:fffe]/mcp", "Teredo embedding 127.0.0.1"),
    ("https://[2002:a9fe:a9fe::]/mcp", "6to4 embedding 169.254.169.254"),
)

METADATA_HOST_VECTORS: tuple[str, ...] = (
    "https://metadata.google.internal/computeMetadata/v1",
    "https://metadata.google/computeMetadata/v1",
    "https://metadata/latest/meta-data",
    "https://instance-data/latest/meta-data",
    "https://169.254.169.254/latest/meta-data",
    "https://0.0.0.0/mcp",
    "https://corp.internal/mcp",
    "https://printer.local/mcp",
)


class TestSSRFEdgeEncodingVectors(unittest.TestCase):
    def test_obfuscated_ipv4_vectors_are_rejected(self) -> None:
        for url, label in OBFUSCATED_IPV4_VECTORS:
            with self.subTest(label=label, url=url):
                with self.assertRaises(MCPConfigurationError):
                    validate_mcp_url(url, allow_loopback=False, resolve_dns=False)

    def test_ipv6_edge_vectors_are_rejected(self) -> None:
        for url, label in IPV6_VECTORS:
            with self.subTest(label=label, url=url):
                with self.assertRaises(MCPConfigurationError):
                    validate_mcp_url(url, allow_loopback=False, resolve_dns=False)

    def test_metadata_hostname_vectors_are_rejected(self) -> None:
        for url in METADATA_HOST_VECTORS:
            with self.subTest(url=url):
                with self.assertRaises(MCPConfigurationError):
                    validate_mcp_url(url, allow_loopback=False, resolve_dns=False)

    def test_teredo_and_sixtofour_embedded_addresses_are_classified(self) -> None:
        teredo_loopback = ipaddress.ip_address("2001:0000:4136:e378:8000:63bf:80ff:fffe")
        self.assertEqual(teredo_loopback.teredo[1], ipaddress.IPv4Address("127.0.0.1"))
        self.assertTrue(is_private_or_metadata_ip(teredo_loopback))

        teredo_metadata = ipaddress.ip_address("2001:0000:4136:e378:8000:63bf:5601:5601")
        self.assertEqual(teredo_metadata.teredo[1], ipaddress.IPv4Address("169.254.169.254"))
        self.assertTrue(is_private_or_metadata_ip(teredo_metadata))

        sixtofour_metadata = ipaddress.ip_address("2002:a9fe:a9fe::")
        self.assertEqual(sixtofour_metadata.sixtofour, ipaddress.IPv4Address("169.254.169.254"))
        self.assertTrue(is_private_or_metadata_ip(sixtofour_metadata))

        # 2001::/23 is itself IANA special-purpose space, so even a Teredo
        # address with public embedded endpoints remains fail-closed.
        public_teredo = ipaddress.ip_address("2001:0000:0808:0808:8000:63bf:f7f7:f7f7")
        self.assertEqual(public_teredo.teredo[1], ipaddress.IPv4Address("8.8.8.8"))
        self.assertTrue(is_private_or_metadata_ip(public_teredo))

        # 2002::/16 is also special-purpose, so the whole 6to4 range stays
        # fail-closed even when the embedded IPv4 endpoint is public.
        public_sixtofour = ipaddress.ip_address("2002:0808:0808::")
        self.assertEqual(public_sixtofour.sixtofour, ipaddress.IPv4Address("8.8.8.8"))
        self.assertTrue(is_private_or_metadata_ip(public_sixtofour))

    def test_public_ipv6_and_ipv4_remain_allowed(self) -> None:
        self.assertFalse(is_private_or_metadata_ip(ipaddress.ip_address("8.8.8.8")))
        self.assertFalse(is_private_or_metadata_ip(ipaddress.ip_address("2001:4860:4860::8888")))
        validated = validate_mcp_url("https://[2001:4860:4860::8888]/mcp", resolve_dns=False)
        self.assertEqual(validated, "https://[2001:4860:4860::8888]/mcp")


if __name__ == "__main__":
    unittest.main()
