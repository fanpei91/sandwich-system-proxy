package main

import (
    "errors"
    "bufio"
    "net/http/httptest"
    "net/url"
    "time"
    "context"
    "log"
    "net"
    "net/http"
    "testing"

    "github.com/stretchr/testify/require"
)

func TestChinaIPFromDoH(t *testing.T) {
    chinaIPDB := newChinaIPRangeDB()
    client := &http.Client{
        Transport: &http.Transport{
            Proxy: nil,
        },
    }
    local := &localProxyServer{
        client: client,
        dns:    &dnsOverHTTPS{provider: defaultTestDoHProvider},
    }
    host := "www.baidu.com"
    err, answer, _ := local.dns.lookup(host)
    require.Nil(t, err)
    require.NotNil(t, answer)
    require.True(t, chinaIPDB.contains(answer))
}

func TestPullLatestIPRange(t *testing.T) {
    local := &localProxyServer{
        client: &http.Client{
            Transport: &http.Transport{
                Proxy: nil,
            },
        },
        chinaIPRangeDB: newChinaIPRangeDB(),
    }

    ctx, cancel := context.WithCancel(context.Background())

    defer cancel()

    log.Println(local.chinaIPRangeDB.Len())
    err := local.pullLatestIPRange(ctx)
    require.Nil(t, err)
    require.NotZero(t, local.chinaIPRangeDB.Len())
    log.Println(local.chinaIPRangeDB.Len())

    cn := "2001:da8:1001:7::88"
    require.True(t, local.chinaIPRangeDB.contains(net.ParseIP(cn)))

    usa := "172.217.11.68"
    require.False(t, local.chinaIPRangeDB.contains(net.ParseIP(usa)))

    cn = "106.85.37.170"
    require.True(t, local.chinaIPRangeDB.contains(net.ParseIP(cn)))
}

func startFakeRemoteProxy(t *testing.T, got chan<- string) string {
    ln, err := net.Listen("tcp", "127.0.0.1:0")
    require.NoError(t, err)
    t.Cleanup(func() { ln.Close() })
    go func() {
        for {
            conn, err := ln.Accept()
            if err != nil {
                return
            }
            go func(c net.Conn) {
                defer c.Close()
                line, err := bufio.NewReader(c).ReadString('\n')
                if err != nil {
                    return
                }
                got <- line
                c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
            }(conn)
        }
    }()
    return ln.Addr().String()
}

func sendConnect(t *testing.T, proxyAddr, target string) string {
    conn, err := net.Dial("tcp", proxyAddr)
    require.NoError(t, err)
    defer conn.Close()
    conn.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
    conn.SetReadDeadline(time.Now().Add(5 * time.Second))
    resp, err := bufio.NewReader(conn).ReadString('\n')
    require.NoError(t, err)
    return resp
}

type fakeDNS struct {
    ip           net.IP
    err          error
    invalidated  chan string
    invalidatedIP chan net.IP
}

func (f *fakeDNS) lookup(string) (error, net.IP, time.Time) {
    return f.err, f.ip, time.Now()
}

func (f *fakeDNS) invalidate(host string, ip net.IP) {
    if f.invalidated != nil {
        f.invalidated <- host
    }
    if f.invalidatedIP != nil {
        f.invalidatedIP <- ip
    }
}

func (f *fakeDNS) name() string {
    return "fakeDNS"
}

func TestDirectForwardUsesResolvedIP(t *testing.T) {
    gotHost := make(chan string, 1)
    ln, err := net.Listen("tcp", "127.0.0.1:0")
    require.NoError(t, err)
    t.Cleanup(func() { ln.Close() })
    go func() {
        conn, err := ln.Accept()
        if err != nil {
            return
        }
        defer conn.Close()
        req, err := http.ReadRequest(bufio.NewReader(conn))
        if err != nil {
            return
        }
        gotHost <- req.Host
        conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
    }()

    local := &localProxyServer{
        chinaIPRangeDB: &iPRangeDB{},
        dns:            &fakeDNS{ip: net.ParseIP("127.0.0.1")},
    }
    srv := httptest.NewServer(local)
    defer srv.Close()

    _, port, err := net.SplitHostPort(ln.Addr().String())
    require.NoError(t, err)
    target := "direct.example.test:" + port

    conn, err := net.Dial("tcp", srv.Listener.Addr().String())
    require.NoError(t, err)
    defer conn.Close()
    conn.Write([]byte("GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
    conn.SetReadDeadline(time.Now().Add(5 * time.Second))
    resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
    require.NoError(t, err)
    defer resp.Body.Close()
    require.Equal(t, http.StatusOK, resp.StatusCode)
    require.Equal(t, target, <-gotHost)
}

func TestDirectDialFailureInvalidatesDNSCache(t *testing.T) {
    ln, err := net.Listen("tcp", "127.0.0.1:0")
    require.NoError(t, err)
    _, port, err := net.SplitHostPort(ln.Addr().String())
    require.NoError(t, err)
    ln.Close()

    dns := &fakeDNS{
        ip:            net.ParseIP("127.0.0.1"),
        invalidated:   make(chan string, 1),
        invalidatedIP: make(chan net.IP, 1),
    }
    local := &localProxyServer{
        chinaIPRangeDB: &iPRangeDB{},
        dns:            dns,
    }

    srv := httptest.NewServer(local)
    defer srv.Close()

    resp := sendConnect(t, srv.Listener.Addr().String(), "direct.example.test:"+port)
    require.Contains(t, resp, "503")
    require.Equal(t, "direct.example.test", <-dns.invalidated)
    require.True(t, (<-dns.invalidatedIP).Equal(net.ParseIP("127.0.0.1")))
}

func TestRemoteProxyDialFailureReturns503(t *testing.T) {
    remoteURL, err := url.Parse("http://127.0.0.1:1")
    require.NoError(t, err)

    local := &localProxyServer{
        remoteProxyAddr: remoteURL,
        secretKey:       "k",
        chinaIPRangeDB:  &iPRangeDB{},
        dns:             &fakeDNS{ip: net.ParseIP("1.2.3.4")},
    }

    srv := httptest.NewServer(local)
    defer srv.Close()

    resp := sendConnect(t, srv.Listener.Addr().String(), "foreign.example.com:443")
    require.Contains(t, resp, "503")
}

func TestDNSFailureFallsBackToRemoteProxy(t *testing.T) {
    got := make(chan string, 1)
    remoteAddr := startFakeRemoteProxy(t, got)
    remoteURL, err := url.Parse("http://" + remoteAddr)
    require.NoError(t, err)

    local := &localProxyServer{
        remoteProxyAddr: remoteURL,
        secretKey:       "k",
        chinaIPRangeDB:  &iPRangeDB{},
        dns:             &fakeDNS{err: errors.New("dns blocked")},
    }

    srv := httptest.NewServer(local)
    defer srv.Close()

    resp := sendConnect(t, srv.Listener.Addr().String(), "blocked.example.com:443")
    require.Contains(t, resp, "200")
    require.Contains(t, <-got, "CONNECT blocked.example.com:443")
}
