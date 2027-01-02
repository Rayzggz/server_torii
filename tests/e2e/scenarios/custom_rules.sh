#!/usr/bin/env bash
test_custom_rules() {
    local custom=0000000000010000 custom_ip_allow=1000000000010000 custom_flood=0000010000010000
    local custom_challenge=0000001000010000 k uri
    expect block 1 198.18.3.1 "$custom" '/e2e/cookie?mode=strict' default_site -H 'Cookie: role=blocked'
    expect pass 1 198.18.3.1 "$custom" '/e2e/cookie?mode=other' default_site -H 'Cookie: role=blocked'
    expect pass 1 198.18.3.1 "$custom" '/e2e/cookie?mode=strict' default_site -H 'Cookie: role=allowed'
    expect block 1 8.8.8.8 "$custom" /e2e/country
    expect pass "$NUM_NODES" 8.8.8.8 "$custom" /e2e/country
    expect challenge 1 198.18.3.2 "$custom" /e2e/challenge
    expect pass 1 198.18.3.3 "$custom" /e2e/continue
    expect challenge 1 198.18.3.3 0000001000010000 /e2e/continue
    expect pass 1 198.18.3.4 0000001100010000 /e2e/skip
    # Rules are configured but disabled; the feature bit turns them on per request.
    expect pass 1 198.18.0.1 "$ZERO" /neutral default_site -H 'Referer: https://spam.e2e/'
    expect block 1 198.18.0.1 "$custom" /neutral default_site -H 'Referer: https://spam.e2e/'
    expect pass 1 198.18.0.1 "$custom" /neutral default_site -H 'Referer: https://ok.e2e/'
    # Nginx subrequests are GET; the original method comes from Torii-Method.
    expect block 1 198.18.0.2 "$custom" /item default_site -H 'Torii-Method: DELETE'
    expect pass 1 198.18.1.2 "$custom" /item default_site -H 'Torii-Method: DELETE'
    expect challenge 1 198.18.0.3 "$custom" /neutral default_site -A 'Mozilla/5.0 BadBot/1.0'
    assert_eq "$HTTP_REASON" CustomRules:challenge-badbot 'the reason names the rule'
    # Rules refer to the lists of the site by name, whether or not the list itself is switched on:
    # the mask switches every list off, and the rules still see their entries.
    expect block 1 198.51.100.60 "$custom" /e2e/list
    expect block 1 2001:db8:3::7 "$custom" /e2e/list
    expect pass 1 198.51.100.80 "$custom" /e2e/list
    expect block 1 198.18.0.6 "$custom" /protected/123 default_site -A 'Mozilla/5.0 ListRef/1.0'
    expect pass 1 198.18.0.6 "$custom" /protected/abc default_site -A 'Mozilla/5.0 ListRef/1.0'
    # A rule against a path applies to every spelling of it. continue and skip let a request off,
    # so they need every path the request stands for to match; the rule after them blocks these.
    expect block 1 198.18.0.6 "$custom" //protected/%3123 default_site --path-as-is -A 'Mozilla/5.0 ListRef/1.0'
    expect challenge 1 198.18.3.2 "$custom" /x/..//e2e/%63hallenge default_site --path-as-is
    expect block 1 198.18.3.3 "$custom" //e2e/continue default_site --path-as-is
    assert_eq "$HTTP_REASON" CustomRules:unreachable-block 'the rule continue did not skip'
    expect block 1 198.18.3.4 "$custom" /e2e/x/../skip default_site --path-as-is
    # Escapes alone do not make another path, and a rule can be written with them or without.
    expect pass 1 198.18.3.4 "$custom" /e2e/%73kip
    for uri in /%E6%89%8B%E5%86%8C/a /%e6%89%8b%e5%86%8c/a /%E6%89%8B%E5%86%8C%20a; do
        expect pass 1 198.18.3.5 "$custom_challenge" "$uri" exact.e2e.test
    done
    for uri in /%E6%89%8B%E5%86%8C/../a /%E6%89%8B%E5%86%8C%2F..%2Fa //%E6%89%8B%E5%86%8C%20a; do
        expect challenge 1 198.18.3.5 "$custom_challenge" "$uri" exact.e2e.test --path-as-is
    done
    expect pass 1 198.18.3.6 "$custom" /e2e/docs/%E6%96%87%E6%A1%A3/a exact.e2e.test
    for uri in /e2e/docs/a /e2e/docs/%E6%96%87%E6%A1%A3/../a /e2e/docs/%E6%96%87/a; do
        expect block 1 198.18.3.6 "$custom" "$uri" exact.e2e.test --path-as-is
    done
    # IP allow list runs before custom rules.
    expect pass 1 198.51.100.10 "$custom_ip_allow" /neutral default_site -H 'Referer: https://spam.e2e/'
    # allow ends the pipeline, so the later flood check never counts these requests.
    for ((k=1; k<=7; k++)); do expect pass 1 198.18.2.1 "$custom_flood" /health; done
    # skip HTTPFlood only for API calls carrying a key.
    for ((k=1; k<=7; k++)); do
        expect pass 1 198.18.0.4 "$custom_flood" "/api/v1/$k" default_site -H 'X-Api-Key: e2e'
    done
    for ((k=1; k<=5; k++)); do expect pass 1 198.18.0.5 "$custom_flood" "/api/v1/$k"; done
    expect rate_limit 1 198.18.0.5 "$custom_flood" /api/v1/6
    # A key does not take the rest of the site out of the flood check by way of /api/.
    for ((k=1; k<=5; k++)); do
        expect pass 1 198.18.0.7 "$custom_flood" "/api/%2e%2e/item/$k" default_site --path-as-is -H 'X-Api-Key: e2e'
    done
    expect rate_limit 1 198.18.0.7 "$custom_flood" /api/../item/6 default_site --path-as-is -H 'X-Api-Key: e2e'
}
