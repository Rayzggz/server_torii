#!/usr/bin/env bash
# Tests of update-aibot-ranges.sh, through its parse mode: nothing is downloaded or changed.
#
#   bash scripts/update-aibot-ranges_test.sh
#
# Runs every case, prints the ones that failed and exits 1 when there are any.
# Needs what the script needs.
set -Eeuo pipefail

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/update-aibot-ranges.sh"
URL=https://example.com/list
WRITTEN='# Written by scripts/update-aibot-ranges.sh: do not edit.'
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
CASES=0
FAILURES=0

fail() {
    FAILURES=$((FAILURES + 1))
    printf 'FAIL %s\n  input:  %s\n  want:   %s\n  got:    %s\n  stderr: %s\n' \
        "$1" "$2" "$3" "$(<"$TMP/out")" "$(<"$TMP/err")" >&2
}

# run parses the list $3 in format $1 for service $2, and leaves the exit status in STATUS.
run() {
    CASES=$((CASES + 1))
    STATUS=0
    printf '%s' "$3" | bash "$SCRIPT" parse "$1" "$URL" "$2" >"$TMP/out" 2>"$TMP/err" || STATUS=$?
}

# reads NAME FORMAT SERVICE LIST CREATED NETWORK... checks that the list is read as these
# networks. The whole file is compared, with its header and its last newline.
reads() {
    local name=$1 format=$2 service=$3 list=$4 created=$5
    shift 5
    run "$format" "$service" "$list"
    {
        printf '# %s%s\n%s\n' "$URL" "${created:+, created $created}" "$WRITTEN"
        printf '%s\n' "$@"
    } >"$TMP/want"
    if ((STATUS != 0)) || [[ -s "$TMP/err" ]] || ! cmp -s "$TMP/want" "$TMP/out"; then
        fail "$name (exit $STATUS)" "$list" "$(<"$TMP/want")"
    fi
}

# refuses NAME FORMAT SERVICE LIST ERROR checks that the list is an error whose message has
# ERROR in it, and that nothing is printed for it.
refuses() {
    run "$2" "$3" "$4"
    if ((STATUS == 0)) || [[ -s "$TMP/out" ]] || [[ "$(<"$TMP/err")" != *"$5"* ]]; then
        fail "$1 (exit $STATUS)" "$4" "no output and an error containing <$5>"
    fi
}

# reads_network and refuses_network are the same for a JSON list of the one network $1, which is
# written as in a JSON string.
reads_network() {
    reads "network $1" json '' "{\"prefixes\": [{\"ip_prefix\": \"$1\"}]}" '' "$2"
}
refuses_network() {
    refuses "network $1" json '' "{\"prefixes\": [{\"ip_prefix\": \"$1\"}]}" "$2"
}

# JSON

# In order, without duplicates, as package aibot reads them.
reads 'json' json '' '{"creationTime": "2026-01-02T03:04:05", "prefixes": [
    {"ipv6Prefix": "2001:db8::/48"}, {"ipv4Prefix": "198.51.100.9/24"},
    {"ip_prefix": "192.0.2.7"}, {"ipv4Prefix": "198.51.100.0/24"}]}' \
    2026-01-02T03:04:05 192.0.2.7/32 198.51.100.0/24 2001:db8::/48
reads 'json without creationTime' json '' '{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}' '' 192.0.2.0/24
# By the value of the address, not by its text, and then by length.
reads 'order' json '' '{"prefixes": [
    {"ipv6Prefix": "2001:db8:10::/48"}, {"ipv6Prefix": "2001:db8:9::/48"}, {"ipv6Prefix": "2001:db8::/48"},
    {"ipv6Prefix": "2001:db8::/32"}, {"ipv6Prefix": "2001:db8::"}, {"ipv6Prefix": "::1"},
    {"ipv4Prefix": "198.51.100.0/24"}, {"ipv4Prefix": "100.64.0.0/16"}, {"ipv4Prefix": "20.0.0.0/16"},
    {"ipv4Prefix": "9.0.0.0/24"}, {"ipv4Prefix": "9.0.0.0/16"}, {"ipv4Prefix": "9.0.0.0"},
    {"ipv4Prefix": "9.0.0.10"}, {"ipv4Prefix": "9.0.0.9"}]}' '' \
    9.0.0.0/16 9.0.0.0/24 9.0.0.0/32 9.0.0.9/32 9.0.0.10/32 20.0.0.0/16 100.64.0.0/16 198.51.100.0/24 \
    ::1/128 2001:db8::/32 2001:db8::/48 2001:db8::/128 2001:db8:9::/48 2001:db8:10::/48
# The same network written in different ways is one network.
reads 'repeats' json '' '{"prefixes": [
    {"ipv4Prefix": "192.0.2.1"}, {"ipv4Prefix": "192.0.2.1/32"},
    {"ipv6Prefix": "2001:DB8:0:0::1"}, {"ipv6Prefix": "2001:db8::1/128"}]}' '' \
    192.0.2.1/32 2001:db8::1/128

refuses 'IPv4 network too wide' json '' '{"prefixes": [{"ipv4Prefix": "0.0.0.0/0"}]}' 'wider than /12'
refuses 'IPv6 network too wide' json '' '{"prefixes": [{"ipv6Prefix": "2001::/16"}]}' 'wider than /32'
refuses 'invalid address' json '' '{"prefixes": [{"ipv4Prefix": "192.0.2.300"}]}' 'invalid network'
refuses 'IPv4-mapped address' json '' '{"prefixes": [{"ipv6Prefix": "::ffff:192.0.2.1"}]}' 'IPv4-mapped'
refuses 'another key' json '' '{"prefixes": [{"region": "us-east-1"}]}' 'want one of'
refuses 'two keys' json '' '{"prefixes": [{"ip_prefix": "192.0.2.1", "x": "y"}]}' 'want one of'
refuses 'two networks in one entry' json '' \
    '{"prefixes": [{"ipv4Prefix": "192.0.2.1", "ipv6Prefix": "2001:db8::1"}]}' 'want one of'
refuses 'empty string' json '' '{"prefixes": [{"ipv4Prefix": ""}]}' 'want one of'
refuses 'no networks' json '' '{"prefixes": []}' 'no networks'
refuses 'no prefixes' json '' '{}' 'no networks'
refuses 'empty body' json '' '' 'no networks'
refuses 'not an object' json '' '[]' 'Cannot index array'
refuses 'not JSON' json '' '<html></html>' 'parse error'
# One bad network fails the list, wherever it is.
refuses 'one bad network of three' json '' \
    '{"prefixes": [{"ipv4Prefix": "192.0.2.1"}, {"ipv4Prefix": "bad"}, {"ipv4Prefix": "192.0.2.2"}]}' 'invalid network'

# Networks

reads_network 192.0.2.1 192.0.2.1/32
reads_network 192.0.2.77/28 192.0.2.64/28
reads_network 2001:db8::1 2001:db8::1/128
reads_network 10.0.0.0/12 10.0.0.0/12
reads_network 10.31.255.255/12 10.16.0.0/12
reads_network 2001:db8::/32 2001:db8::/32
reads_network 2001:db8::5/64 2001:db8::/64
reads_network 2001:db8:ffff:ffff::/45 2001:db8:fff8::/45
# IPv6 as Go's netip writes it: lower case, no leading zeros, and :: for the longest run of two
# or more zero groups, the first of that length.
reads_network 2001:0DB8:0000:0000:0000:0000:0000:00AB 2001:db8::ab/128
reads_network 2001:db8:0:1:0:0:0:1 2001:db8:0:1::1/128
reads_network 2001:db8:0:0:1:0:0:1 2001:db8::1:0:0:1/128
reads_network 2001:db8:0:1:1:1:1:1 2001:db8:0:1:1:1:1:1/128
reads_network 2001:db8:1:1:1:1:: 2001:db8:1:1:1:1::/128
reads_network 2001:db8::192.0.2.1 2001:db8::c000:201/128

refuses_network 10.0.0.0/11 'network 10.0.0.0/11 is wider than /12'
refuses_network 2001:db8::/31 'network 2001:db8::/31 is wider than /32'
refuses_network fe80::1%eth0 'invalid network'
refuses_network '192.0.2.0/24 ' 'invalid network'
refuses_network '192.0.2.0/24\u0000' 'invalid network'
refuses_network '192.0.2.1\n192.0.2.2' 'invalid network'
refuses_network 192.0.2.0/33 'invalid network'
refuses_network 2001:db8::/129 'invalid network'
refuses_network 192.0.2.0/ 'invalid network'
refuses_network 192.0.2.0/024 'invalid network'
refuses_network 192.0.2 'invalid network'
refuses_network 192.0.2.01 'invalid network'
refuses_network 2001:db8 'invalid network'
refuses_network 2001:db8::1::2 'invalid network'
refuses_network 2001:db8:::1 'invalid network'
refuses_network 2001:db8::12345 'invalid network'
refuses_network 1:2:3:4:5:6:7:8:9 'invalid network'
refuses_network ::ffff:c000:201 'IPv4-mapped'
refuses_network ::ffff:192.0.2.0/120 'IPv4-mapped'

# Web pages

# Only the code block of a page is read: Amazon's pages also hold, in a script, the address of
# whoever fetched them.
PAGE='<html><script>var digitalData = {user: {ipAddress: "203.0.113.50"}};</script>
<div class="list"><pre class="json"><code class="language-json">{
  &quot;creationTime&quot;: &quot;2026-09-08T05:24:10+00:00&quot;,
  &quot;prefixes&quot;: [{&quot;ipv4Prefix&quot;: &quot;192.0.2.1&quot;}]
}</code></pre></div></html>'
reads 'page' page '' "$PAGE" 2026-09-08T05:24:10+00:00 192.0.2.1/32
reads 'page with other escapes' page '' \
    '<pre> <code>{&#34;creationTime&#34;: &#x22;a&amp;lt;&lt;b&gt;&#39;&#34;, "prefixes": [{"ipv4Prefix": "192.0.2.1"}]}</code> </pre>' \
    "a&lt;<b>'" 192.0.2.1/32
refuses 'page with two code blocks' page '' \
    "$PAGE"'<pre><code>{"prefixes": [{"ipv4Prefix": "198.51.100.1"}]}</code></pre>' 'found 2'
refuses 'page without a code block' page '' \
    '<html><script>{"prefixes": [{"ipv4Prefix": "203.0.113.50"}]}</script></html>' 'found 0'

# SAIL

SAIL='schema        = "draft-kelley-webbotauth-sail-00"
modified      = 2026-11-14T02:20:00Z
expires_after = 3600  # seconds

[[prefix_sets]]
name          = "agentic-browser-use"
# exclusive=true: all traffic from these ranges is documented here.
exclusive     = true
ipv4_prefixes = [
  "192.0.2.1",
  "198.51.100.0/24", # a comment
]
ipv6_prefixes = ["2001:db8::/48"]

[[prefix_sets]]
name          = "other"
ipv4_prefixes = ["203.0.113.0/24"]
ipv6_prefixes = []

[[services]]
name        = "Claude-Agent"
exhaustive  = true
prefix_sets = ["agentic-browser-use"]

[[services]]
name        = "Other-Agent"
prefix_sets = ["other", "agentic-browser-use"]
'

# A service has the networks of the prefix sets it names, and no others.
reads 'sail' sail Claude-Agent "$SAIL" 2026-11-14T02:20:00Z 192.0.2.1/32 198.51.100.0/24 2001:db8::/48
reads 'sail service with two prefix sets' sail Other-Agent "$SAIL" 2026-11-14T02:20:00Z \
    192.0.2.1/32 198.51.100.0/24 203.0.113.0/24 2001:db8::/48
reads 'sail with CRLF' sail Claude-Agent "${SAIL//$'\n'/$'\r\n'}" 2026-11-14T02:20:00Z \
    192.0.2.1/32 198.51.100.0/24 2001:db8::/48

refuses 'unknown service' sail Missing "$SAIL" 'want one table named "Missing", found 0'
refuses 'unknown prefix set' sail Other-Agent "${SAIL/'["other", '/'["missing", '}" 'named "missing"'
refuses 'another schema' sail Claude-Agent "${SAIL/-sail-00/-sail-01}" schema
refuses 'unterminated array' sail Other-Agent "${SAIL%$']\n'}" 'unterminated array'
refuses 'a standard table' sail Claude-Agent "$SAIL"$'[services.extra]\n' 'want key = value'
refuses 'not strings' sail Other-Agent "${SAIL/'["203.0.113.0/24"]'/'[1, 2]'}" 'want strings'
refuses 'invalid network in a prefix set' sail Other-Agent "${SAIL/203.0.113.0/203.0.113.256}" 'invalid network'

refuses 'unknown format' xml '' '{"prefixes": [{"ipv4Prefix": "192.0.2.1"}]}' 'unknown format'

if ((FAILURES > 0)); then
    printf '%d of %d cases failed\n' "$FAILURES" "$CASES" >&2
    exit 1
fi
printf 'PASS: %d cases\n' "$CASES"
