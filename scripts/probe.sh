#!/usr/bin/env bash
# Read-only checks against the tenant in .env. Confirms the assumptions the
# provider makes about the API before running acceptance tests.
#
#   scripts/probe.sh                 # connectivity, paths, attributes
#   scripts/probe.sh <application>   # also dump an app by ID (secret redacted)
set -euo pipefail

cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
: "${VERIFY_TENANT:?set in .env}" "${VERIFY_CLIENT_ID:?set in .env}" "${VERIFY_CLIENT_SECRET:?set in .env}"
base="https://${VERIFY_TENANT#https://}"
base="${base%/}"

token=$(curl -sf -X POST "$base/oauth2/token" \
  -d grant_type=client_credentials \
  --data-urlencode "client_id=$VERIFY_CLIENT_ID" \
  --data-urlencode "client_secret=$VERIFY_CLIENT_SECRET" |
  python3 -I -c 'import json,sys; print(json.load(sys.stdin)["access_token"])') || {
  echo "token request failed: check tenant and API client credentials" >&2
  exit 1
}
echo "token: ok"

status() { curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" -H "Accept: application/scim+json, application/json" "$base$1"; }

for p in /v1.0/applications /appaccess/v1.0/applications /v2.0/Users?count=1 /v2.0/Groups?count=1 /v1.0/attributes; do
  printf '%-34s %s\n' "$p" "$(status "$p")"
done

echo "groupIds attribute:"
curl -sf -H "Authorization: Bearer $token" "$base/v1.0/attributes" |
  python3 -I -c 'import json,sys; [print("  ", a.get("id"), a.get("name"), a.get("credName")) for a in json.load(sys.stdin) if "group" in (a.get("name","")+a.get("credName","")).lower()]'

echo "OIDC applications:"
curl -sf -H "Authorization: Bearer $token" "$base/v1.0/applications" |
  python3 -I -c '
import json,sys
d=json.load(sys.stdin)
apps=d.get("_embedded",{}).get("applications",[]) if isinstance(d,dict) else d
for a in apps:
    if a.get("providers",{}).get("sso",{}).get("userOptions")=="oidc" or a.get("type")=="OpenID Connect":
        print("  ", a.get("_links",{}).get("self",{}).get("href","").rsplit("/",1)[-1], a.get("templateId"), a.get("name"))
'

if [[ $# -gt 0 ]]; then
  curl -sf -H "Authorization: Bearer $token" "$base/v1.0/applications/$1" |
    python3 -I -c '
import json,sys
d=json.load(sys.stdin)
p=d.get("providers",{}).get("oidc",{}).get("properties",{})
if p.get("clientSecret"): p["clientSecret"]="<present, %d chars>" % len(p["clientSecret"])
print(json.dumps(d,indent=2))
'
fi
