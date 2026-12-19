import struct
from types import SimpleNamespace

from ldap3 import MOCK_SYNC, NONE, Connection, Server

from openhound_sccm.clients.ad import ADClient, ADCredentials
from openhound_sccm.context import SourceContext

COMPUTER_DN = "CN=SQL01,CN=Computers,DC=mayyhem,DC=com"
COMPUTER_SID = "S-1-5-21-1-2-3-1105"
MP_DN = "CN=SMS-MP-PS1-SQL01.MAYYHEM.COM,CN=System Management,CN=System,DC=mayyhem,DC=com"


def _sid_bytes(sid):
    parts = sid.split("-")
    subs = [int(x) for x in parts[3:]]
    return (bytes([int(parts[1]), len(subs)]) + int(parts[2]).to_bytes(6, "big")
            + b"".join(struct.pack("<I", s) for s in subs))


def _directory():
    # No schema: the offline AD schema lacks the SCCM classes.
    conn = Connection(Server("dc.invalid", get_info=NONE), user="CN=reader,DC=mayyhem,DC=com",
                      password="x", client_strategy=MOCK_SYNC)
    conn.strategy.add_entry("CN=reader,DC=mayyhem,DC=com", {"objectClass": ["person"], "userPassword": "x"})
    conn.strategy.add_entry(MP_DN, {"objectClass": ["top", "mSSMSManagementPoint"],
                                    "cn": "SMS-MP-PS1-SQL01.MAYYHEM.COM",
                                    "dNSHostName": "sql01.mayyhem.com"})
    conn.strategy.add_entry(COMPUTER_DN, {"objectClass": ["top", "person", "user", "computer"],
                                          "cn": "SQL01", "sAMAccountName": "SQL01$",
                                          "dNSHostName": "SQL01.mayyhem.com",
                                          "objectSid": _sid_bytes(COMPUTER_SID)})
    assert conn.bind()
    client = ADClient(ADCredentials(domain="mayyhem.com", domain_controller="dc.invalid"))
    client.bind = lambda: conn
    return client


def test_resolve_never_matches_a_sidless_management_point_object():
    client = _directory()
    filters = []
    search = client.paged_search

    def recording_search(search_filter, *args, **kwargs):
        filters.append(search_filter)
        return search(search_filter, *args, **kwargs)

    client.paged_search = recording_search

    result = SourceContext._ldap_resolve(SimpleNamespace(ad=client), "sql01.mayyhem.com", "mayyhem.com")

    assert (result or {}).get("object_sid") == COMPUTER_SID
    # Only the first match is kept, so the filter must not match the SID-less object at all.
    matched = [entry["distinguished_name"] for entry in search(filters[0], ["cn"])]
    assert matched == [COMPUTER_DN]
