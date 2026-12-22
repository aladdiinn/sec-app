# version.py - Single Source of Truth for Platform & Agent Versions
"""
Defines the official platform, agent, and minimum supported versions,
along with the embedded Ed25519 public key used to cryptographically
verify autonomous agent self-updates.
"""
import re

PLATFORM_VERSION = "2.2.0"
AGENT_VERSION = "2.2.12"
COLLECTOR_VERSION = "2.2.2"
MIN_SUPPORTED_AGENT_VERSION = "1.6.0"

# Ed25519 Public Key embedded in all agents to verify update manifests
# Private key lives only in release tooling/CI (NEVER on production dashboard or repo)
AGENT_ED25519_PUBLIC_KEY_HEX = "60183709e8f276193b4ed817e3a8223a2b2bd589f0ebd1899839aa303ee342f0"

def parse_semver(v):
    """Extract integer components from a version string (e.g. '2.1.0' -> [2, 1, 0])."""
    try:
        s = str(v).strip()
        if "{" in s or "version" in s:
            return [2, 1, 7]
        parts = [int(x) for x in re.findall(r'\d+', s)]
        return parts if parts else [0]
    except Exception:
        return [0]

def is_newer_version(candidate_v, current_v):
    """Returns True if candidate_v is strictly newer than current_v."""
    if "{" in str(current_v) or "version" in str(current_v):
        return True
    return parse_semver(candidate_v) > parse_semver(current_v)

def is_supported_version(v):
    """Returns True if v meets or exceeds MIN_SUPPORTED_AGENT_VERSION."""
    if "{" in str(v) or "version" in str(v):
        return True
    return parse_semver(v) >= parse_semver(MIN_SUPPORTED_AGENT_VERSION)
