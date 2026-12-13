from app.checks import run_checks
from app.model import (
    Snapshot,
    apply_drafts,
    fqdn,
    parse_dhcp,
    suggest_hostname,
    valid_hostname,
    validate_new,
)
from app.pihole import PiholeState


def snap(hosts=(), cnames=(), dhcp=(), domain="home.lan"):
    return Snapshot.from_state(PiholeState(hosts=list(hosts), cnames=list(cnames), dhcp_hosts=list(dhcp)), domain)


def test_fqdn_and_names():
    assert fqdn("nas", "home.lan") == "nas.home.lan"
    assert fqdn("nas.other.net", "home.lan") == "nas.other.net"
    assert suggest_hostname("Großes NAS") == "grosses-nas"
    assert valid_hostname("radon.home.lan")
    assert not valid_hostname("großes-nas")
    assert not valid_hostname("-bad")


def test_parse_dhcp():
    d = parse_dhcp("DC:A6:32:5B:AC:EA,10.0.0.38,strontium,24h")
    assert (d.mac, d.ip, d.hostname, d.extra) == ("dc:a6:32:5b:ac:ea", "10.0.0.38", "strontium", ["24h"])


def test_resolve_cname_chain():
    s = snap(["10.0.0.86 radon.home.lan"], ["rn.home.lan,radon.home.lan", "nas.home.lan,rn.home.lan"])
    assert s.resolve("nas.home.lan") == ["10.0.0.86"]
    assert s.resolve("NAS.home.lan.") == ["10.0.0.86"]
    assert set(s.aliases_for(["radon.home.lan"])) == {"rn.home.lan", "nas.home.lan"}


def test_apply_drafts():
    current = ["10.0.0.1 a.home.lan", "10.0.0.2 b.home.lan"]
    drafts = [
        {"kind": "hosts", "op": "delete", "value": "10.0.0.1  a.home.lan"},
        {"kind": "hosts", "op": "add", "value": "10.0.0.3 c.home.lan"},
        {"kind": "cname", "op": "add", "value": "x,y"},
    ]
    new, problems = apply_drafts(current, "hosts", drafts)
    assert new == ["10.0.0.2 b.home.lan", "10.0.0.3 c.home.lan"]
    assert problems == []
    _, problems = apply_drafts(["10.0.0.2 b.home.lan"], "hosts", drafts[:1])
    assert problems and "no longer exists" in problems[0]


def test_validate_new():
    s = snap(["10.0.0.86 radon.home.lan"], ["rn.home.lan,radon.home.lan"], ["aa:bb:cc:dd:ee:ff,10.0.0.40,x"])
    assert validate_new("hosts", "10.0.0.5 neu.home.lan", s) == []
    assert validate_new("hosts", "10.0.0.5 rn.home.lan", s)  # exists as CNAME
    assert validate_new("hosts", "10.0.0.999 a.home.lan", s)
    assert validate_new("cname", "radon.home.lan,x.home.lan", s)  # exists as A
    assert validate_new("dhcp", "aa:bb:cc:dd:ee:ff,10.0.0.41", s)  # MAC taken
    assert validate_new("dhcp", "11:bb:cc:dd:ee:ff,10.0.0.40", s)  # IP taken
    assert validate_new("dhcp", "11:bb:cc:dd:ee:ff,10.9.0.40", s, "10.0.0.0/24")  # outside network
    assert validate_new("dhcp", "11:bb:cc:dd:ee:ff,10.0.0.41,host", s, "10.0.0.0/24") == []


def titles(issues):
    return [i.title for i in issues]


def test_checks_generic():
    s = snap(
        ["10.0.0.38 paperless.home.lan", "10.0.0.38 strontium.home.lan"],
        ["paperless.home.lan,strontium.home.lan", "broken.home.lan,strontum.home.lan",
         "homebridge,strontium.home.lan", "homebridge.home.lan,radon.home.lan"],
    )
    issues = run_checks(s, "10.0.0.0/24", element_scheme=False)
    t = titles(issues)
    assert "paperless.home.lan is both an A record and a CNAME" in t
    broken = next(i for i in issues if i.title.startswith("CNAME broken"))
    assert broken.fix_text == "Point broken.home.lan to strontium.home.lan"
    assert any("homebridge and homebridge.home.lan point to different hosts" == x for x in t)
    assert issues[0].severity == "error"


def test_checks_elements_like_a_real_network():
    d = "home.lan"
    hosts = [f"10.0.0.{n} {name}.{d}" for n, name in
             [(23, "vandanium"), (92, "uran"), (100, "lafermium"), (118, "oganesson"), (19, "kalium")]]
    hosts.append(f"10.0.0.92 fermium.{d}")
    cnames = [f"v.{d},vanadium.{d}", f"og.{d},organesson.{d}", f"fm.{d},fermium.{d}", f"u.{d},uran.{d}"]
    s = snap(hosts, cnames, domain=d)
    issues = run_checks(s, "10.0.0.0/24", element_scheme=True)
    by_title = {i.title: i for i in issues}

    # broken Og CNAME is pointed to the real A record
    og = by_title[f"CNAME og.{d} points to organesson.{d}, which does not exist"]
    assert og.fixes == [("cname", "delete", f"og.{d},organesson.{d}"), ("cname", "add", f"og.{d},oganesson.{d}")]
    # V: the A record has the typo, so the fix is a rename, not a retarget
    v = by_title[f"CNAME v.{d} points to vanadium.{d}, which does not exist"]
    assert v.fixes == []
    rename = by_title[f"10.0.0.23 is named vandanium.{d}, expected vanadium"]
    assert rename.fixes == [("hosts", "delete", f"10.0.0.23 vandanium.{d}"), ("hosts", "add", f"10.0.0.23 vanadium.{d}")]
    # fermium sits on .92 and is removed there, lafermium is renamed
    misplaced = by_title[f"fermium.{d} is on 10.0.0.92, but fermium has number 100"]
    assert misplaced.fixes == [("hosts", "delete", f"10.0.0.92 fermium.{d}")]
    assert by_title[f"10.0.0.100 is named lafermium.{d}, expected fermium"].fixes
    # missing symbol CNAME for potassium
    k = by_title["Symbol K is missing for 10.0.0.19"]
    assert k.fixes == [("cname", "add", f"K.{d},kalium.{d}")]
    # missing A record for hydrogen
    assert by_title["10.0.0.1 (hydrogen) has no A record"].fixes == [("hosts", "add", f"10.0.0.1 wasserstoff.{d}")]
