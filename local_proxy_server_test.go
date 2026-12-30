package main

import (
    "io"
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

func TestBadDomainCache(t *testing.T) {
    var c badDomainCache
    require.False(t, c.contains("a.com"))
    require.True(t, c.add("a.com"))
    require.False(t, c.add("a.com"))
    require.True(t, c.contains("a.com"))

    c.entries["a.com"] = time.Now().Add(-time.Second)
    require.False(t, c.contains("a.com"))
    require.True(t, c.add("a.com"))
}

func TestBadDomainGoesToRemoteProxy(t *testing.T) {
    got := make(chan string, 1)
    remoteAddr := startFakeRemoteProxy(t, got)
    remoteURL, err := url.Parse("http://" + remoteAddr)
    require.NoError(t, err)

    local := &localProxyServer{
        remoteProxyAddr: remoteURL,
        secretKey:       "k",
        chinaIPRangeDB:  &iPRangeDB{},
    }
    local.badDomains.add("ws-subscriptions-clob.polymarket.com")

    srv := httptest.NewServer(local)
    defer srv.Close()

    resp := sendConnect(t, srv.Listener.Addr().String(), "ws-subscriptions-clob.polymarket.com:443")
    require.Contains(t, resp, "200")
    require.Contains(t, <-got, "CONNECT ws-subscriptions-clob.polymarket.com:443")
}

func TestDirectDialFailureMarksDomainAndFallsBackToRemote(t *testing.T) {
    got := make(chan string, 2)
    remoteAddr := startFakeRemoteProxy(t, got)
    remoteURL, err := url.Parse("http://" + remoteAddr)
    require.NoError(t, err)

    local := &localProxyServer{
        remoteProxyAddr: remoteURL,
        secretKey:       "k",
        chinaIPRangeDB:  &iPRangeDB{},
    }

    srv := httptest.NewServer(local)
    defer srv.Close()

    resp := sendConnect(t, srv.Listener.Addr().String(), "127.0.0.1:1")
    require.Contains(t, resp, "200")
    require.Contains(t, <-got, "CONNECT 127.0.0.1:1")
    require.True(t, local.badDomains.contains("127.0.0.1"))

    // 已标记的域名第二次直接走远端，不再尝试直连
    resp = sendConnect(t, srv.Listener.Addr().String(), "127.0.0.1:1")
    require.Contains(t, resp, "200")
    require.Contains(t, <-got, "CONNECT 127.0.0.1:1")
}

func TestDirectHandshakeTimeoutMarksDomain(t *testing.T) {
    silent, err := net.Listen("tcp", "127.0.0.1:0")
    require.NoError(t, err)
    defer silent.Close()
    go func() {
        for {
            conn, err := silent.Accept()
            if err != nil {
                return
            }
            defer conn.Close()
            io.Copy(io.Discard, conn)
        }
    }()

    local := &localProxyServer{
        remoteProxyAddr: &url.URL{Scheme: "http", Host: "127.0.0.1:1"},
        secretKey:       "k",
        chinaIPRangeDB:  &iPRangeDB{},
    }
    srv := httptest.NewServer(local)
    defer srv.Close()

    conn, err := net.Dial("tcp", srv.Listener.Addr().String())
    require.NoError(t, err)
    defer conn.Close()
    conn.Write([]byte("CONNECT " + silent.Addr().String() + " HTTP/1.1\r\nHost: " + silent.Addr().String() + "\r\n\r\n"))
    conn.SetDeadline(time.Now().Add(10 * time.Second))
    r := bufio.NewReader(conn)
    resp, err := r.ReadString('\n')
    require.NoError(t, err)
    require.Contains(t, resp, "200")
    _, err = r.ReadString('\n')
    require.NoError(t, err)
    conn.Write([]byte("hello"))

    // 对端不回数据，本地应在 firstByteTimeout 后关闭连接并标记域名
    _, err = r.ReadByte()
    require.Error(t, err)
    host, _, _ := net.SplitHostPort(silent.Addr().String())
    require.True(t, local.badDomains.contains(host))
}

func TestDirectHandshakeSuccessRelays(t *testing.T) {
    echo, err := net.Listen("tcp", "127.0.0.1:0")
    require.NoError(t, err)
    defer echo.Close()
    go func() {
        for {
            conn, err := echo.Accept()
            if err != nil {
                return
            }
            go func(c net.Conn) {
                defer c.Close()
                io.Copy(c, c)
            }(conn)
        }
    }()

    local := &localProxyServer{
        remoteProxyAddr: &url.URL{Scheme: "http", Host: "127.0.0.1:1"},
        secretKey:       "k",
        chinaIPRangeDB:  &iPRangeDB{},
    }
    srv := httptest.NewServer(local)
    defer srv.Close()

    conn, err := net.Dial("tcp", srv.Listener.Addr().String())
    require.NoError(t, err)
    defer conn.Close()
    conn.Write([]byte("CONNECT " + echo.Addr().String() + " HTTP/1.1\r\nHost: " + echo.Addr().String() + "\r\n\r\n"))
    conn.SetDeadline(time.Now().Add(10 * time.Second))
    r := bufio.NewReader(conn)
    resp, err := r.ReadString('\n')
    require.NoError(t, err)
    require.Contains(t, resp, "200")
    _, err = r.ReadString('\n')
    require.NoError(t, err)

    conn.Write([]byte("hello"))
    buf := make([]byte, 5)
    _, err = io.ReadFull(r, buf)
    require.NoError(t, err)
    require.Equal(t, "hello", string(buf))

    host, _, _ := net.SplitHostPort(echo.Addr().String())
    require.False(t, local.badDomains.contains(host))
}
