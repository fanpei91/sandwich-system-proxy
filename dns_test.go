package main

import (
    "log"
    "net"
    "testing"
    "time"

    "github.com/stretchr/testify/require"
)

var (
    defaultTestDoHProvider = "https://doh.360.cn/dns-query"
)

func TestLookupStaticHost(t *testing.T) {
    log.Println(goLookupIPFiles("youtube.com"))
    log.Println(goLookupIPFiles("localhost"))
    log.Println(goLookupIPFiles("host.docker.internal"))
    log.Println((&dnsOverHostsFile{}).lookup("host.docker.internal"))
}

func TestCachedDNSLookUP(t *testing.T) {
    dns := newCachedDNS(&dnsOverHostsFile{}, &dnsOverHTTPS{provider: defaultTestDoHProvider}, &dnsOverUDP{})
    log.Println(dns.lookup("youtube.com"))
    log.Println(dns.lookup("localhost"))
    log.Println(dns.lookup("www.google.com"))
    log.Println(dns.lookup("www.baidu.com"))
}

func TestDNSOverHTTPSLookUP(t *testing.T) {
    dns := &dnsOverHTTPS{provider: defaultTestDoHProvider}
    log.Println(dns.lookup("www.baidu.com"))
}

type countingDNS struct {
    lookups int
    ip      net.IP
}

func (c *countingDNS) lookup(string) (error, net.IP, time.Time) {
    c.lookups++
    return nil, c.ip, time.Now().Add(time.Hour)
}

func (c *countingDNS) invalidate(string, net.IP) {}

func (c *countingDNS) name() string { return "countingDNS" }

func TestCachedDNSInvalidate(t *testing.T) {
    backend := &countingDNS{ip: net.ParseIP("1.2.3.4")}
    d := newCachedDNS(backend)

    _, ip, _ := d.lookup("example.com")
    require.True(t, ip.Equal(net.ParseIP("1.2.3.4")))
    require.Equal(t, 1, backend.lookups)

    // 缓存的 IP 与新 IP 不同，不应删除缓存
    d.invalidate("example.com", net.ParseIP("5.6.7.8"))
    d.lookup("example.com")
    require.Equal(t, 1, backend.lookups)

    // 缓存的 IP 相同，应删除缓存，下次重新解析
    d.invalidate("example.com", net.ParseIP("1.2.3.4"))
    d.lookup("example.com")
    require.Equal(t, 2, backend.lookups)
}

func BenchmarkCachedDNSLookUP(b *testing.B) {
    var dns dnsResovler
    dns = newCachedDNS(
        &dnsOverHostsFile{},
        &dnsOverHTTPS{provider: defaultTestDoHProvider},
        &dnsOverUDP{},
    )

    for i := 0; i < b.N; i++ {
        dns.lookup("www.baidu.com")
    }
}

func BenchmarkUDPDNSLookUP(b *testing.B) {
    var dns dnsResovler
    dns = &dnsOverUDP{}

    for i := 0; i < b.N; i++ {
        dns.lookup("www.baidu.com")
    }
}
