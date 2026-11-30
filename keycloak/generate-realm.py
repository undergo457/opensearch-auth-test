#!/usr/bin/env python3
"""Generate keycloak/realm-opensearch.json.

Creates a large flat set of groups (A1000, A1001, ...), a few test users with
overlapping group memberships, and the OIDC clients used by the stack.
Re-run after editing the constants below:  python3 keycloak/generate-realm.py
"""
import json
import os

REALM = "opensearch"
GROUP_START, GROUP_COUNT = 1000, 2000          # A1000 .. A2999
PASSWORD = "password"

# username -> (first group, last group) inclusive, or explicit list
USERS = {
    "alice": range(1000, 1200),   # 200 groups
    "bob":   range(1100, 1300),   # 200 groups, overlaps alice on A1100-A1199
    "carol": range(1000, 2000),   # 1000 groups - large token stress test (API only)
    "dave":  [1000],              # single group
    "erin":  [],                  # no groups at all
}

def g(n):
    return f"A{n}"

groups_mapper = {
    "name": "groups",
    "protocol": "openid-connect",
    "protocolMapper": "oidc-group-membership-mapper",
    "config": {
        "claim.name": "groups",
        "full.path": "false",
        "id.token.claim": "true",
        "access.token.claim": "true",
        "userinfo.token.claim": "true",
        "introspection.token.claim": "true",
    },
}

def client(client_id, secret, **kw):
    c = {
        "clientId": client_id,
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": False,
        "clientAuthenticatorType": "client-secret",
        "secret": secret,
        "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "protocolMappers": [groups_mapper],
        "attributes": {"post.logout.redirect.uris": "+"},
    }
    c.update(kw)
    return c

realm = {
    "realm": REALM,
    "enabled": True,
    "sslRequired": "none",
    "accessTokenLifespan": 900,
    "ssoSessionIdleTimeout": 3600,
    "groups": [{"name": g(n), "path": f"/{g(n)}"} for n in range(GROUP_START, GROUP_START + GROUP_COUNT)],
    "users": [
        {
            "username": name,
            "enabled": True,
            "email": f"{name}@example.test",
            "emailVerified": True,
            "firstName": name.capitalize(),
            "lastName": "Test",
            "credentials": [{"type": "password", "value": PASSWORD, "temporary": False}],
            "groups": [f"/{g(n)}" for n in nums],
        }
        for name, nums in USERS.items()
    ],
    "clients": [
        client(
            "opensearch-dashboards", "dashboards-secret",
            standardFlowEnabled=True,
            redirectUris=["http://localhost:5601/*"],
            webOrigins=["http://localhost:5601"],
            rootUrl="http://localhost:5601",
        ),
        # Used by scripts/demo.sh to get a subject token with the password grant.
        client("test-client", "test-client-secret", directAccessGrantsEnabled=True),
    ],
}

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "realm-opensearch.json")
with open(out, "w") as f:
    json.dump(realm, f, indent=1)
print(f"wrote {out}: {GROUP_COUNT} groups, {len(USERS)} users")
