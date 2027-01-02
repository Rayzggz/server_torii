#!/usr/bin/env bash
test_access() {
    local ip uri
    for ip in 198.51.100.10 198.51.100.17 ::ffff:198.51.100.17; do
        # Allow short-circuits URL block; .10 is also in the IP block list.
        expect pass 1 "$ip" 1101000000000000 /blocked
    done
    for ip in 198.51.100.10 198.51.100.41 ::ffff:198.51.100.41; do expect block 1 "$ip" 0100000000000000; done
    for ip in 198.51.100.48 2001:db8:4::42; do expect pass 1 "$ip" 0100000000000000; done
    for uri in /allowed /overlap /public/123; do
        expect pass 1 203.0.113.110 0011001000000000 "$uri"
    done
    for uri in /blocked /private/123 /overlap; do expect block 1 203.0.113.110 0001000000000000 "$uri"; done
    for uri in /blocked-extra /private/abc; do expect pass 1 203.0.113.110 0001000000000000 "$uri"; done
    for ip in 198.51.100.60 198.51.100.65 ::ffff:198.51.100.65; do expect challenge 1 "$ip" 0000000001000000; done
    # IPv6 networks are listed like IPv4 ones: 2001:db8:1::/48 allowed, :2::/48 blocked, :3::/48 challenged.
    expect pass 1 2001:db8:1::42 1001000000000000 /blocked
    expect block 1 2001:db8:1::42 0001000000000000 /blocked
    expect block 1 2001:db8:2::42 0100000000000000
    expect pass 1 2001:db8:2::42 "$ZERO"
    expect challenge 1 2001:db8:3::42 0000000001000000
    expect pass 1 2001:db8:4::42 0100000001000000
    expect pass 1 198.51.100.80 0000000001000000
    for uri in /challenge /protected/123; do expect challenge 1 203.0.113.111 0000000000100000 "$uri"; done
    expect pass 1 203.0.113.111 0000000000100000 /protected/abc
    expect block 1 198.51.100.41 0110000000000000 /allowed

    # An entry against a URL applies to every spelling of it. curl would resolve the dots itself
    # without --path-as-is.
    for uri in //blocked /%62locked /x/../blocked /x/%2e%2E/blocked /x/..%2fblocked //private/123 /%70rivate/%3123; do
        expect block 1 203.0.113.110 0001000000000000 "$uri" default_site --path-as-is
    done
    expect challenge 1 203.0.113.111 0000000000100000 /./%70rotected/123 default_site --path-as-is
    expect pass 1 203.0.113.110 0001000000000000 '/neutral?next=/../blocked'
    # An entry that lets requests off does so for the path nginx serves and not for the query. The
    # site challenges every request its allow list does not let off.
    for uri in /allowed /%61llowed /open/page '/open/a%20b?next=/../x' '/site.css?v=2'; do
        expect pass 1 203.0.113.112 0010001000000000 "$uri" exact.e2e.test
    done
    for uri in //allowed '/allowed?x=1' /open/../page /open/%2e%2e/page /open/..%2Fpage '/page?x=.css' '/page?.css'; do
        expect challenge 1 203.0.113.112 0010001000000000 "$uri" exact.e2e.test --path-as-is
    done
    # A path that has to be escaped is written in a list either way. The lists have /文档/ and
    # "/my files/a" as they are read, and /图片/ and "/your files/a" as they are sent.
    for uri in /%E6%96%87%E6%A1%A3/a /%e6%96%87%e6%a1%a3/a%20b /%E5%9B%BE%E7%89%87/a /%e5%9b%be%e7%89%87/a /my%20files/a /your%20files/a; do
        expect pass 1 203.0.113.112 0010001000000000 "$uri" exact.e2e.test
    done
    for uri in /%E6%96%87/a /%E6%96%87%E6%A1%A3/../page /%E5%9B%BE%E7%89%87/%2e%2e/page /%E6%96%87%E6%A1%A3%2F..%2Fpage /%25E6%2596%2587%25E6%25A1%25A3/a //my%20files/a '/my%20files/a?x=1'; do
        expect challenge 1 203.0.113.112 0010001000000000 "$uri" exact.e2e.test --path-as-is
    done
}
