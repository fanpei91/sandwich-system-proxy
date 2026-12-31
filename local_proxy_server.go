package main

import (
    "bufio"
    "context"
    "crypto/tls"
    "errors"
    "fmt"
    "io"
    "log"
    "math"
    "net"
    "net/http"
    "net/url"
    "sort"
    "strconv"
    "strings"
    "sync"
    "time"
)

const (
    headerSecret = "Misha-Secret"

    directDialTimeout = 2 * time.Second
    firstByteTimeout  = 3 * time.Second
    badDomainTTL      = 30 * time.Minute

    ipDBRefreshCheckInterval    = time.Minute
    ipDBRefreshRetryInterval    = 10 * time.Minute
    ipDBRefreshMaxRetryInterval = time.Hour
)

// nextIPDBRetryDelay 计算拉取失败后的下次重试间隔：10 分钟起步，翻倍，封顶 1 小时。
func nextIPDBRetryDelay(current time.Duration) time.Duration {
    if current == 0 {
        return ipDBRefreshRetryInterval
    }
    if next := current * 2; next < ipDBRefreshMaxRetryInterval {
        return next
    }
    return ipDBRefreshMaxRetryInterval
}

// badDomainCache 记录直连失败的域名。命中的域名不再做 IP 分流判断，直接交给远端代理，由远端解析 DNS。
type badDomainCache struct {
    sync.Mutex
    entries map[string]time.Time
}

func (c *badDomainCache) contains(host string) bool {
    c.Lock()
    defer c.Unlock()
    expireAt, ok := c.entries[host]
    if !ok {
        return false
    }
    if time.Now().After(expireAt) {
        delete(c.entries, host)
        return false
    }
    return true
}

// add 标记域名，返回是否为新标记（用于只记录一次日志）。
func (c *badDomainCache) add(host string) bool {
    c.Lock()
    defer c.Unlock()
    if c.entries == nil {
        c.entries = make(map[string]time.Time)
    }
    now := time.Now()
    if expireAt, ok := c.entries[host]; ok && now.Before(expireAt) {
        return false
    }
    c.entries[host] = now.Add(badDomainTTL)
    return true
}

type localProxyServer struct {
    remoteProxyAddr           *url.URL
    secretKey                 string
    chinaIPRangeDB            *iPRangeDB
    forceForwardToRemoteProxy bool
    client                    *http.Client
    dns                       dnsResovler
    badDomains                badDomainCache
}

func (proxy *localProxyServer) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
    targetAddr := appendPort(req.Host, req.URL.Scheme)
    host, port, _ := net.SplitHostPort(targetAddr)

    if proxy.forceForwardToRemoteProxy {
        proxy.forwardToRemoteProxy(rw, req)
        return
    }

    if proxy.badDomains.contains(host) {
        log.Println(fmt.Sprintf("origin <-> local <-> remote <-> %s(bad domain)", host))
        proxy.forwardToRemoteProxy(rw, req)
        return
    }

    var err error
    targetIP := net.ParseIP(host)
    if targetIP == nil {
        if err, targetIP, _ = proxy.dns.lookup(host); err != nil {
            log.Printf("resolve %s error: %v", host, err)
        }
    }
    if targetIP == nil {
        http.Error(rw, fmt.Sprintf("lookup %s: no such host", host), http.StatusServiceUnavailable)
        return
    }

    req.URL.Host = targetIP.String() + ":" + port
    if proxy.chinaIPRangeDB.contains(targetIP) || privateIPRange.contains(targetIP) {
        log.Println(fmt.Sprintf("origin <-> local <-> %s(%s)", host, targetIP))
        proxy.forwardToTarget(rw, req, targetAddr, host)
        return
    }

    log.Println(fmt.Sprintf("origin <-> local <-> remote <-> %s(%s)", host, targetIP))
    proxy.forwardToRemoteProxy(rw, req)
}

func (proxy *localProxyServer) forwardToTarget(rw http.ResponseWriter, req *http.Request, targetAddr string, host string) {
    target, err := net.DialTimeout("tcp", targetAddr, directDialTimeout)
    if err != nil {
        if proxy.badDomains.add(host) {
            log.Println(fmt.Sprintf("direct dial %s failed: %v, mark domain and retry via remote proxy", targetAddr, err))
        }
        proxy.forwardToRemoteProxy(rw, req)
        return
    }

    client, _, _ := rw.(http.Hijacker).Hijack()

    if req.Method == http.MethodConnect {
        client.Write([]byte(fmt.Sprintf("%s 200 OK\r\n\r\n", req.Proto)))
        proxy.transferConnect(client, target, host)
        return
    }

    if v := req.Header.Get("Proxy-Connection"); v != "" {
        req.Header.Del("Proxy-Connection")
        req.Header.Set("Connection", v)
    }
    req.Write(target)

    go transfer(client, target)
    transfer(target, client)
}

// transferConnect 转发 CONNECT 隧道，并在握手阶段检测对端是否无响应。
func (proxy *localProxyServer) transferConnect(client net.Conn, target net.Conn, host string) {
    defer client.Close()
    defer target.Close()

    buf := make([]byte, 32*1024)

    // 先等客户端发出第一块数据（TLS ClientHello），服务端才会响应。
    n, err := client.Read(buf)
    if n > 0 {
        if _, err = target.Write(buf[:n]); err != nil {
            return
        }
    }
    if err != nil {
        return
    }

    target.SetReadDeadline(time.Now().Add(firstByteTimeout))
    n, err = target.Read(buf)
    if err != nil {
        if proxy.badDomains.add(host) {
            log.Println(fmt.Sprintf("direct handshake with %s failed: %v, mark domain, next connection will use remote proxy", host, err))
        }
        return
    }
    target.SetReadDeadline(time.Time{})

    if _, err = client.Write(buf[:n]); err != nil {
        return
    }

    go transfer(target, client)
    transfer(client, target)
}

func (proxy *localProxyServer) forwardToRemoteProxy(rw http.ResponseWriter, req *http.Request) {
    client, _, _ := rw.(http.Hijacker).Hijack()
    var remoteProxy net.Conn
    var err error

    remoteProxyAddr := appendPort(proxy.remoteProxyAddr.Host, proxy.remoteProxyAddr.Scheme)

    if proxy.remoteProxyAddr.Scheme == "https" {
        remoteProxy, err = tls.Dial("tcp", remoteProxyAddr, nil)
    } else {
        remoteProxy, err = net.Dial("tcp", remoteProxyAddr)
    }
    if err != nil {
        return
    }

    req.Header.Set(headerSecret, proxy.secretKey)
    req.Write(remoteProxy)

    go transfer(remoteProxy, client)
    transfer(client, remoteProxy)
}

func (proxy *localProxyServer) pullLatestIPRange(ctx context.Context) error {
    addr := "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"
    req, _ := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
    req.Header.Set("User-Agent", "curl/8.7.1")
    res, err := proxy.client.Do(req)
    if res != nil {
        defer res.Body.Close()
    }
    if err != nil {
        return err
    }
    if res.StatusCode != http.StatusOK {
        return fmt.Errorf("unexpected status code: %s", res.Status)
    }

    reader := bufio.NewReader(res.Body)
    var line []byte
    var db []*ipRange
    for {
        select {
        case <-ctx.Done():
            return nil
        default:
        }

        if line, _, err = reader.ReadLine(); err != nil && err == io.EOF {
            break
        } else if err != nil {
            return err
        }

        if len(line) == 0 || line[0] == '#' {
            continue
        }

        parts := strings.SplitN(string(line), "|", 6)
        if len(parts) != 6 {
            continue
        }

        cc, typ, start, value := parts[1], parts[2], parts[3], parts[4]
        if !(cc == "CN" && (typ == "ipv4" || typ == "ipv6")) {
            continue
        }

        prefixLength, err := strconv.Atoi(value)
        if err != nil {
            return err
        }
        if typ == "ipv4" {
            prefixLength = 32 - int(math.Log(float64(prefixLength))/math.Log(2))
        }

        db = append(db, &ipRange{value: fmt.Sprintf("%s/%d", start, prefixLength)})
    }

    if len(db) == 0 {
        return errors.New("empty ip range db")
    }
    if len(db) < 1000 {
        return fmt.Errorf("too few ip ranges: %d, refuse to replace the current IP database", len(db))
    }

    proxy.setIPRangeDB(db)
    proxy.saveIPDBCache(db)
    return nil
}

// startIPDBRefreshLoop 每分钟按 wall time 检查一次缓存是否过期，过期就拉取；
// 失败后短间隔重试并退避。短周期检查可避免睡眠期间定时器停走导致的过期不刷新。
func (proxy *localProxyServer) startIPDBRefreshLoop(ctx context.Context, interval time.Duration, fetchedAt time.Time) {
    retryDelay := time.Duration(0)
    var nextAttempt time.Time // 零值表示可立即尝试
    for {
        if ctx.Err() != nil {
            return
        }
        if cacheNeedsRefresh(fetchedAt, interval) && !time.Now().Before(nextAttempt) {
            if err := proxy.refreshLatestIPRange(ctx); err != nil {
                retryDelay = nextIPDBRetryDelay(retryDelay)
                nextAttempt = time.Now().Round(0).Add(retryDelay)
                log.Printf("retry pulling the latest IP database in %s", retryDelay)
            } else {
                fetchedAt = time.Now().Round(0) // 去掉单调时钟读数，确保 TTL 判断用 wall time
                retryDelay = 0
                nextAttempt = time.Time{}
            }
            continue
        }
        timer := time.NewTimer(ipDBRefreshCheckInterval)
        select {
        case <-ctx.Done():
            timer.Stop()
            return
        case <-timer.C:
        }
    }
}

func (proxy *localProxyServer) refreshLatestIPRange(ctx context.Context) error {
    log.Printf("start pulling the latest IP database at %s", time.Now())
    err := proxy.pullLatestIPRange(ctx)
    if err != nil {
        log.Printf("failed to pull the latest IP database: %s, time: %s", err, time.Now())
    }
    log.Printf("end pulling the latest IP database at %s", time.Now())
    return err
}

func (proxy *localProxyServer) setIPRangeDB(db []*ipRange) {
    proxy.chinaIPRangeDB.Lock()
    defer proxy.chinaIPRangeDB.Unlock()
    proxy.chinaIPRangeDB.db = db
    proxy.chinaIPRangeDB.init()
    sort.Sort(proxy.chinaIPRangeDB)
}

func (proxy *localProxyServer) loadIPDBCache() (time.Time, error) {
    path, err := ipDBCachePath()
    if err != nil {
        return time.Time{}, err
    }
    db, fetchedAt, err := loadIPDBCacheFile(path)
    if err != nil {
        return time.Time{}, err
    }
    proxy.setIPRangeDB(db)
    log.Printf("loaded IP database cache %s (%d ranges, fetched at %s)", path, len(db), fetchedAt.Format(time.RFC3339))
    return fetchedAt, nil
}

func (proxy *localProxyServer) saveIPDBCache(db []*ipRange) {
    path, err := ipDBCachePath()
    if err == nil {
        err = saveIPDBCacheFile(path, db, time.Now())
    }
    if err != nil {
        log.Printf("failed to save IP database cache: %s", err)
    }
}

func transfer(dst io.WriteCloser, src io.ReadCloser) {
    defer dst.Close()
    defer src.Close()
    io.Copy(dst, src)
}

func appendPort(host string, schema string) string {
    if strings.Index(host, ":") < 0 || strings.HasSuffix(host, "]") {
        if schema == "https" {
            host += ":443"
        } else {
            host += ":80"
        }
    }
    return host
}
