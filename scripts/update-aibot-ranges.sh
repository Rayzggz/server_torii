#!/usr/bin/env bash
# Downloads the address lists that the operators of AI crawlers publish and writes each to
# internal/aibot/ranges/<name>.txt, one network per line, in order. Torii ships the lists:
# commit the ones that changed.
#
#   bash scripts/update-aibot-ranges.sh                       download every list
#   bash scripts/update-aibot-ranges.sh parse FORMAT URL [SERVICE] < body
#                                                             print the file for one downloaded list
#
# A list that cannot be downloaded or read keeps its old file, and the script fails.
# Needs curl, jq, awk and sort.
set -Eeuo pipefail
export LC_ALL=C

missing=()
for tool in curl jq awk sort; do
    command -v "$tool" >/dev/null || missing+=("$tool")
done
if ((${#missing[@]})); then
    printf 'not installed: %s\n' "${missing[*]}" >&2
    exit 2
fi

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RANGES="$ROOT/internal/aibot/ranges"

# name is the file in ranges/, without .txt, that package aibot knows the list by.
# format is one of:
#   json  the format most operators publish their lists in, after Google's:
#         {"creationTime": "...", "prefixes": [{"ipv4Prefix": "192.0.2.0/24"}, {"ipv6Prefix": "2001:db8::/32"}]}
#   page  that JSON in the one <pre><code> block of a web page
#   sail  the format of draft-kelley-webbotauth-sail-00, in which a service names the sets of
#         networks it uses; service is the service whose networks are read
# name format url [service]
sources() {
    cat <<'EOF'
openai-gptbot json https://openai.com/gptbot.json
openai-searchbot json https://openai.com/searchbot.json
openai-chatgpt-user json https://openai.com/chatgpt-user.json
anthropic-bots json https://claude.com/crawling/bots.json
anthropic-claude-agent sail https://claude.com/.well-known/sail Claude-Agent
perplexity-perplexitybot json https://www.perplexity.ai/perplexitybot.json
perplexity-user json https://www.perplexity.ai/perplexity-user.json
google-agents json https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json
amazon-amazonbot page https://developer.amazon.com/amazonbot/ip-addresses/
amazon-searchbot page https://developer.amazon.com/amazonbot/searchbot-ip-addresses/
amazon-user page https://developer.amazon.com/amazonbot/live-ip-addresses/
commoncrawl-ccbot json https://index.commoncrawl.org/ccbot.json
mistral-index json https://mistral.ai/mistralai-index-ips.json
mistral-user json https://mistral.ai/mistralai-user-ips.json
kimi-kimibot json https://www.kimi.ai/policies/kimibot.json
kimi-searchbot json https://www.kimi.ai/policies/kimi-searchbot.json
kimi-user json https://www.kimi.ai/policies/kimi-user.json
duckduckgo-duckassistbot json https://duckduckgo.com/duckassistbot.json
EOF
}
# anthropic-bots is one list for ClaudeBot, Claude-SearchBot and Claude-User.
# Two lists of Google are left out on purpose, and Google-GeminiNotebook has no list for it.
# user-triggered-fetchers-google.json has the addresses of Google-GeminiNotebook, but also those of
# other services, such as the website translation proxy (*.translate.goog). That proxy fetches a page
# with the User-Agent of its visitor, so an address in the list does not confirm the crawler: anyone
# can send its name from there. user-triggered-fetchers.json is for fetches by the customers of
# Google Cloud.

# The readers below print what a list says in one form: "created" and a tab and when the operator
# says it made the list, as it writes it, or nothing when it does not say; then the networks as
# the operator writes them, one per line.

# read_json reads a list in the JSON format. Amazon's list of Amzn-SearchBot writes "ip_prefix"
# where the others write ipv4Prefix or ipv6Prefix.
read_json() {
    jq -r '
        "created\t" + ((.creationTime // "") | tostring | gsub("[[:cntrl:]]"; "")),
        ((.prefixes // []) | to_entries[] | .key as $i | .value
            | (if type == "object" then (.ipv4Prefix // .ipv6Prefix // .ip_prefix) else null end) as $network
            | if (type == "object" and length == 1 and ($network | type) == "string" and $network != "") | not
              then error("prefix #\($i + 1): want one of ipv4Prefix, ipv6Prefix and ip_prefix, got \(tojson)")
              # A network is printed on a line of its own: one with a line break in it would be read as two.
              elif $network | test("[[:cntrl:]]")
              then error("prefix #\($i + 1): invalid network \($network | tojson)")
              else $network
              end)
    '
}

# code_block prints the text of the one <pre><code> block of a web page. Nothing else on the page
# is looked at: the scripts of Amazon's pages also hold the address of whoever fetched them.
code_block() {
    awk '
        { page = page $0 "\n" }
        END {
            found = 0
            while (match(page, /<pre[^>]*>[ \t\r\n]*<code[^>]*>/)) {
                page = substr(page, RSTART + RLENGTH)
                if (!match(page, /<\/code>[ \t\r\n]*<\/pre>/))
                    break
                block = substr(page, 1, RSTART - 1)
                page = substr(page, RSTART + RLENGTH)
                found++
            }
            if (found != 1) {
                printf "want one <pre><code> block in the page, found %d\n", found > "/dev/stderr"
                exit 1
            }
            gsub(/&(quot|#34|#x22);/, "\"", block)
            gsub(/&(apos|#39|#x27);/, "\047", block)
            gsub(/&lt;/, "<", block)
            gsub(/&gt;/, ">", block)
            gsub(/&amp;/, "\\&", block)
            printf "%s", block
        }
    '
}

# read_sail reads the networks of one service from a SAIL file: the networks of the prefix sets
# that the service names.
#
#   [[prefix_sets]]
#   name          = "agentic-browser-use"
#   ipv4_prefixes = ["192.0.2.1", "198.51.100.0/24"]
#   ipv6_prefixes = []
#
#   [[services]]
#   name        = "Claude-Agent"
#   prefix_sets = ["agentic-browser-use"]
#
# It reads the part of TOML that SAIL files use: arrays of tables ([[name]]), comments, and keys
# whose value is a string without escapes, an array of such strings or something else, which is
# kept as written.
read_sail() {
    awk -v service="$1" -v schema="draft-kelley-webbotauth-sail-00" '
        function fail(message) {
            print message > "/dev/stderr"
            failed = 1
            exit 1
        }
        function trim(s) {
            sub(/^[ \t\r]+/, "", s)
            sub(/[ \t\r]+$/, "", s)
            return s
        }
        # strip_comment removes a comment: from a # that is not in a string to the end.
        function strip_comment(s,    i, c, in_string) {
            in_string = 0
            for (i = 1; i <= length(s); i++) {
                c = substr(s, i, 1)
                if (c == "\"")
                    in_string = !in_string
                else if (c == "#" && !in_string)
                    return substr(s, 1, i - 1)
            }
            return s
        }
        # quoted reports whether value is a string, and leaves its text in unquoted.
        function quoted(value) {
            if (value !~ /^"[^"\\]*"$/ || value ~ /[[:cntrl:]]/)
                return 0
            unquoted = substr(value, 2, length(value) - 2)
            return 1
        }
        # named returns the one table of a kind whose name key is name.
        function named(kind, name,    t, found, count) {
            count = 0
            for (t = 1; t <= tables; t++)
                if (table_kind[t] == kind && ((t, "name") in strings) && strings[t, "name"] == name) {
                    found = t
                    count++
                }
            if (count != 1)
                fail(sprintf("want one table named \"%s\", found %d", name, count))
            return found
        }
        { lines[NR] = $0 }
        END {
            # Table 0 holds the keys before the first table.
            current = 0
            for (i = 1; i <= NR; i++) {
                line = trim(strip_comment(lines[i]))
                if (line == "")
                    continue
                if (substr(line, 1, 2) == "[[") {
                    name = trim(substr(line, 3, length(line) - 4))
                    if (substr(line, length(line) - 1) != "]]" || name == "")
                        fail(sprintf("line %d: invalid table header %s", i, line))
                    current = ++tables
                    table_kind[current] = name
                    continue
                }
                at = index(line, "=")
                if (!at)
                    fail(sprintf("line %d: want key = value, got %s", i, line))
                key = trim(substr(line, 1, at - 1))
                value = trim(substr(line, at + 1))
                # An array goes on until its closing bracket, which may be lines further down.
                if (substr(value, 1, 1) == "[") {
                    while (substr(value, length(value)) != "]") {
                        if (++i > NR)
                            fail(sprintf("key %s: unterminated array", key))
                        value = value " " trim(strip_comment(lines[i]))
                    }
                    count = split(substr(value, 2, length(value) - 2), items, ",")
                    list = ""
                    for (j = 1; j <= count; j++) {
                        item = trim(items[j])
                        if (item == "")
                            continue
                        if (!quoted(item))
                            fail(sprintf("key %s: want strings, got %s", key, item))
                        list = list unquoted "\n"
                    }
                    arrays[current, key] = list
                    continue
                }
                if (quoted(value))
                    strings[current, key] = unquoted
                else
                    raw[current, key] = value
            }

            if (strings[0, "schema"] != schema)
                fail(sprintf("schema \"%s\", want \"%s\"", strings[0, "schema"], schema))
            wanted = named("services", service)
            printf "created\t%s\n", raw[0, "modified"]
            sets = split(arrays[wanted, "prefix_sets"], set_names, "\n")
            for (s = 1; s < sets; s++) {
                set = named("prefix_sets", set_names[s])
                printf "%s%s", arrays[set, "ipv4_prefixes"], arrays[set, "ipv6_prefixes"]
            }
        }
    '
}

# canonical reads networks in CIDR notation, or single addresses, one per line, and prints each
# as Go writes it, after a key that sorts them by address and then by length.
#
# Networks wider than /12 for IPv4 and /32 for IPv6 are refused: a crawler does not fetch from
# all of them, and a list that has one is more likely broken than right. Every client in it would
# be taken for the crawler.
canonical() {
    awk '
        function fail(message) {
            print message > "/dev/stderr"
            failed = 1
            exit 1
        }
        function hex(s,    i, digit, value) {
            if (length(s) < 1 || length(s) > 4)
                return -1
            value = 0
            for (i = 1; i <= length(s); i++) {
                digit = index("0123456789abcdef", tolower(substr(s, i, 1))) - 1
                if (digit < 0)
                    return -1
                value = value * 16 + digit
            }
            return value
        }
        # parse4 reads a dotted IPv4 address into octet[1..4].
        function parse4(s,    count, parts, i) {
            count = split(s, parts, ".")
            if (count != 4)
                return 0
            for (i = 1; i <= 4; i++) {
                if (parts[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || parts[i] + 0 > 255)
                    return 0
                octet[i] = parts[i] + 0
            }
            return 1
        }
        # groups reads the colon-separated groups of s into group[at+1..], and returns how many.
        # The last one may be a dotted IPv4 address when tail is set: it counts as two.
        function groups(s, at, tail,    count, parts, i, value, n) {
            if (s == "")
                return 0
            count = split(s, parts, ":")
            n = 0
            for (i = 1; i <= count; i++) {
                if (i == count && tail && index(parts[i], ".")) {
                    if (!parse4(parts[i]))
                        return -1
                    group[at + ++n] = octet[1] * 256 + octet[2]
                    group[at + ++n] = octet[3] * 256 + octet[4]
                    continue
                }
                value = hex(parts[i])
                if (value < 0)
                    return -1
                group[at + ++n] = value
            }
            return n
        }
        # parse6 reads an IPv6 address into group[1..8].
        function parse6(s,    gap, left, right, n, m, i, tmp) {
            gap = index(s, "::")
            if (!gap) {
                return groups(s, 0, 1) == 8
            }
            left = substr(s, 1, gap - 1)
            right = substr(s, gap + 2)
            if (index(right, "::") || substr(right, 1, 1) == ":")
                return 0
            n = groups(left, 0, 0)
            if (n < 0)
                return 0
            m = groups(right, 8, 1)
            if (m < 0 || n + m > 7)
                return 0
            for (i = 1; i <= m; i++)
                tmp[i] = group[8 + i]
            for (i = n + 1; i <= 8 - m; i++)
                group[i] = 0
            for (i = 1; i <= m; i++)
                group[8 - m + i] = tmp[i]
            return 1
        }
        # mask clears the low bits of a number that is width bits long, keeping the first keep.
        function mask(value, width, keep,    unit) {
            if (keep >= width)
                return value
            if (keep <= 0)
                return 0
            unit = 2 ^ (width - keep)
            return int(value / unit) * unit
        }
        # format6 writes group[1..8] as Go does: the longest run of two or more zero groups,
        # the first one of that length, is written as "::".
        function format6(    i, run, start, best, best_start, out) {
            best = 0
            run = 0
            for (i = 1; i <= 8; i++) {
                if (group[i] == 0) {
                    if (run == 0)
                        start = i
                    run++
                    if (run > best) {
                        best = run
                        best_start = start
                    }
                } else
                    run = 0
            }
            if (best < 2)
                best_start = 0
            out = ""
            for (i = 1; i <= 8; i++) {
                if (i == best_start) {
                    out = out "::"
                    i += best - 1
                    continue
                }
                if (out != "" && substr(out, length(out)) != ":")
                    out = out ":"
                out = out sprintf("%x", group[i])
            }
            return out
        }
        {
            sub(/\r$/, "")
            network = $0
            if (network == "")
                next
            address = network
            bits = ""
            slash = index(network, "/")
            if (slash) {
                address = substr(network, 1, slash - 1)
                bits = substr(network, slash + 1)
                if (bits !~ /^(0|[1-9][0-9]?[0-9]?)$/)
                    fail(sprintf("invalid network \"%s\"", network))
                bits += 0
            }
            if (index(address, ":")) {
                # A zone, as in fe80::1%eth0, is not a hex digit and fails here.
                if (!parse6(address))
                    fail(sprintf("invalid network \"%s\"", network))
                if (bits == "")
                    bits = 128
                if (bits > 128)
                    fail(sprintf("invalid network \"%s\"", network))
                if (group[1] + group[2] + group[3] + group[4] + group[5] == 0 && group[6] == 65535)
                    fail(sprintf("IPv4-mapped network \"%s\"", network))
                key = "6"
                for (i = 1; i <= 8; i++) {
                    group[i] = mask(group[i], 16, bits - (i - 1) * 16)
                    key = key sprintf("%04x", group[i])
                }
                text = format6() "/" bits
                if (bits < 32)
                    fail(sprintf("network %s is wider than /32", text))
            } else {
                if (!parse4(address))
                    fail(sprintf("invalid network \"%s\"", network))
                if (bits == "")
                    bits = 32
                if (bits > 32)
                    fail(sprintf("invalid network \"%s\"", network))
                key = "4"
                for (i = 1; i <= 4; i++) {
                    octet[i] = mask(octet[i], 8, bits - (i - 1) * 8)
                    key = key sprintf("%03d", octet[i])
                }
                text = octet[1] "." octet[2] "." octet[3] "." octet[4] "/" bits
                if (bits < 12)
                    fail(sprintf("network %s is wider than /12", text))
            }
            printf "%s%03d %s\n", key, bits, text
        }
    '
}

# render reads a downloaded list of the given format and prints its file as package aibot reads
# it: comments, then one network per line, in order and without repeats.
render() {
    local format=$1 url=$2 service=${3:-} list created networks
    case "$format" in
        json) list=$(read_json) || return 1 ;;
        page) list=$(code_block | read_json) || return 1 ;;
        sail) list=$(read_sail "$service") || return 1 ;;
        *) printf 'unknown format %s\n' "$format" >&2; return 1 ;;
    esac
    created=${list%%$'\n'*}
    created=${created#created$'\t'}
    networks=$(printf '%s\n' "$list" | sed 1d | canonical | sort -u | cut -d' ' -f2) || return 1
    if [[ -z "$networks" ]]; then
        printf 'the list has no networks\n' >&2
        return 1
    fi
    printf '# %s' "$url"
    if [[ -n "$created" ]]; then
        printf ', created %s' "$created"
    fi
    printf '\n# Written by scripts/update-aibot-ranges.sh: do not edit.\n%s\n' "$networks"
}

# update downloads one list and replaces its file, which is left alone when anything fails.
update() {
    local name=$1 format=$2 url=$3 service=${4:-}
    curl --fail --silent --show-error --location --proto '=https' --max-time 30 \
        --max-filesize 8388608 --output "$TMP/body" "$url" || return 1
    render "$format" "$url" "$service" <"$TMP/body" >"$TMP/list" || return 1
    mv "$TMP/list" "$RANGES/$name.txt"
}

if [[ ${1:-} == parse ]]; then
    if (($# < 3 || $# > 4)); then
        printf 'usage: %s parse FORMAT URL [SERVICE] < body\n' "$0" >&2
        exit 2
    fi
    render "$2" "$3" "${4:-}"
    exit
fi
if (($# > 0)); then
    printf 'usage: %s [parse FORMAT URL [SERVICE] < body]\n' "$0" >&2
    exit 2
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
failed=0
while read -r name format url service; do
    # The messages of what failed are already on stderr; this line says which list they are about.
    if ! update "$name" "$format" "$url" "$service"; then
        printf '%s: not updated\n' "$name" >&2
        failed=1
    fi
done < <(sources)
exit "$failed"
