"""Conservative network identity guard; MAC evidence is not cryptographic proof."""
from netguard.inventory import normalize_mac
from netguard.security_events import state, set_state

def verify_identity(con, gateway, candidates, *, require_evidence=True):
    known = state(con, "identity-gateway-mac") or state(con, "gateway-mac")
    known_ip = state(con, "identity-gateway-ip") or state(con, "gateway-ip")
    if known_ip and known_ip != gateway:
        raise ValueError("Network identity mismatch: gateway IP changed.")
    macs = {normalize_mac(x) for x in candidates}
    macs = {x for x in macs if x != "00:00:00:00:00:00" and not int(x[:2],16)&1}
    if len(macs) != 1:
        if known or require_evidence or len(macs)>1:
            raise ValueError("Network identity unverified: a unique gateway MAC is required.")
        return
    mac = next(iter(macs))
    if known and known != mac:
        raise ValueError("Network identity mismatch: select or create the correct network profile.")
    with con:
        set_state(con, "identity-gateway-mac", mac)
        set_state(con, "identity-gateway-ip", gateway)
