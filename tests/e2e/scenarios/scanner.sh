#!/usr/bin/env bash
test_scanner() {
    # The payloads are sent as they are: nothing in them is for this shell to expand.
    # shellcheck disable=SC2016
    local scanner=0000000000001000 both=0000000000011000 jndi='${jndi:ldap://203.0.113.9/a}' uri
    # The section is configured but switched off; the feature bit turns it on per request.
    expect pass 1 198.18.7.1 "$ZERO" /.env
    expect block 1 198.18.7.1 "$scanner" /.env
    assert_eq "$HTTP_REASON" Scanner:secrets.env 'the reason names the rule'
    for uri in /api/.env.local /%2eenv /%252eenv /.ENV; do
        expect block 1 198.18.7.1 "$scanner" "$uri"
        assert_eq "$HTTP_REASON" Scanner:secrets.env "reason of $uri"
    done
    expect block 1 198.18.7.1 "$scanner" /.git/config
    assert_eq "$HTTP_REASON" Scanner:secrets.vcs 'reason of a repository'
    expect block 1 198.18.7.1 "$scanner" '/download?file=..%2F..%2F..%2Fetc%2Fpasswd'
    assert_eq "$HTTP_REASON" Scanner:exploits.traversal 'reason of a traversal'
    # Headers of the client are looked at as well.
    expect block 1 198.18.7.1 "$scanner" /neutral default_site -H "X-Api-Version: $jndi"
    assert_eq "$HTTP_REASON" Scanner:exploits.log4shell 'reason of a header'
    # A group is challenged, one rule of it is blocked, and a block comes before a challenge.
    expect challenge 1 198.18.7.2 "$scanner" /neutral default_site -A 'sqlmap/1.7.2#stable (https://sqlmap.org)'
    assert_eq "$HTTP_REASON" Scanner:tools.attack 'reason of a tool'
    expect block 1 198.18.7.2 "$scanner" /neutral default_site -A 'Mozilla/5.0 zgrab/0.x'
    assert_eq "$HTTP_REASON" Scanner:tools.survey 'reason of a rule set apart from its group'
    expect block 1 198.18.7.2 "$scanner" /.env default_site -A 'sqlmap/1.7.2#stable (https://sqlmap.org)'
    assert_eq "$HTTP_REASON" Scanner:secrets.env 'reason of a block and a challenge'
    # Observed: the request passes and leaves a line in the events of the site.
    expect pass 1 198.18.7.3 "$scanner" /uploads/alfa.php
    log_line "$RUN/node1/log/default_site/events.log" '[info] scanner ip=198.18.7.3 ' ' rule=webshells.names ' ' uri=/uploads/alfa.php '
    # Groups without an action, and what merely looks like a signature.
    for uri in /wp-login.php /HNAP1/ /index.php?threads/x.1/ /.well-known/security.txt /config.json \
        '/search?q=etc/passwd' '/search?q=chmod+777' /wiki/etc/passwd /.env.example /hnap1-explained /user/repo.git/info/refs /threads/how-to-use-curl.123/; do
        expect pass 1 198.18.7.4 "$scanner" "$uri"
    done
    expect pass 1 198.18.7.4 "$scanner" /neutral default_site -A curl/8.5.0
    expect pass 1 198.18.7.4 "$scanner" /neutral default_site -H 'Cookie: prefs={"theme":"dark"}'
    # A custom rule exempts a path, and reads the rule a request matches with the check switched
    # off: devices has no action in the scanner section.
    expect block 1 198.18.7.5 "$scanner" /e2e/scanner-docs/.env
    expect pass 1 198.18.7.5 "$both" /e2e/scanner-docs/.env
    expect block 1 198.18.7.5 0000000000010000 /HNAP1/
    assert_eq "$HTTP_REASON" CustomRules:block-device-probe 'the custom rule reads torii.scanner'
    # With a hit limit the first matches are only counted; the next one is blocked, and the client
    # with it, on the site that made the block and until it expires.
    local events="$RUN/node1/log/expiry/events.log" k
    for ((k=1; k<=3; k++)); do expect pass 1 198.18.7.6 "$scanner" /.env expiry.test; done
    log_line "$events" '[info] scanner ip=198.18.7.6 ' ' rule=secrets.env action=counted '
    expect pass 1 198.18.7.6 "$scanner" /neutral expiry.test
    expect block 1 198.18.7.6 "$scanner" /.env expiry.test
    assert_eq "$HTTP_REASON" Scanner:secrets.env 'reason above the hit limit'
    expect block 1 198.18.7.6 "$ZERO" /neutral expiry.test
    assert_eq "$HTTP_REASON" ActionRule 'reason of a blocked client'
    # A blocked client is stopped before the check: probing on does not prolong the block.
    expect block 1 198.18.7.6 "$scanner" /.env expiry.test
    assert_eq "$HTTP_REASON" ActionRule 'reason of a blocked client that probes on'
    expect pass 1 198.18.7.6 "$ZERO"
    expect pass 1 198.18.7.7 "$ZERO" /neutral expiry.test
    log_line "$events" '[info] client blocked ip=198.18.7.6 client=198.18.7.6 cause="Scanner secrets.env" limit=3/300s duration=3s '
    log_line "$events" '[info] decision ip=198.18.7.6 verdict=block reason=Scanner:secrets.env note="hit_limit 3/300s" '
    wait_decision pass 8 1 198.18.7.6 "$ZERO" /neutral expiry.test
    # The block started the count anew.
    expect pass 1 198.18.7.6 "$scanner" /.env expiry.test
}
