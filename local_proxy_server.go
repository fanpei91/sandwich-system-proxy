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
    "time"
)

const (
    headerSecret = "Misha-Secret"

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

type localProxyServer struct {
    remoteProxyAddr           *url.URL
    secretKey                 string
    chinaIPRangeDB            *iPRangeDB
    forceForwardToRemoteProxy bool
    client                    *http.Client
    dns                       dnsResovler
}

func (proxy *localProxyServer) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
    targetAddr := appendPort(req.Host, req.URL.Scheme)
    host, port, _ := net.SplitHostPort(targetAddr)

    if proxy.forceForwardToRemoteProxy {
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
        log.Println(fmt.Sprintf("resolve %s failed, forward to remote proxy", host))
        proxy.forwardToRemoteProxy(rw, req)
        return
    }

    if proxy.chinaIPRangeDB.contains(targetIP) || privateIPRange.contains(targetIP) {
        log.Println(fmt.Sprintf("origin <-> local <-> %s(%s)", host, targetIP))
        proxy.forwardToTarget(rw, req, host, targetIP, net.JoinHostPort(targetIP.String(), port))
        return
    }

    log.Println(fmt.Sprintf("origin <-> local <-> remote <-> %s(%s)", host, targetIP))
    proxy.forwardToRemoteProxy(rw, req)
}

func (proxy *localProxyServer) forwardToTarget(rw http.ResponseWriter, req *http.Request, host string, targetIP net.IP, dialAddr string) {
    target, err := net.Dial("tcp", dialAddr)
    if err != nil {
        log.Printf("dial %s for %s failed: %v", dialAddr, req.Host, err)
        proxy.dns.invalidate(host, targetIP)
        http.Error(rw, err.Error(), http.StatusServiceUnavailable)
        return
    }

    client, _, _ := rw.(http.Hijacker).Hijack()

    if req.Method == http.MethodConnect {
        client.Write([]byte(fmt.Sprintf("%s 200 OK\r\n\r\n", req.Proto)))
    } else {
        if v := req.Header.Get("Proxy-Connection"); v != "" {
            req.Header.Del("Proxy-Connection")
            req.Header.Set("Connection", v)
        }
        req.Write(target)
    }

    go transfer(client, target)
    transfer(target, client)
}

func (proxy *localProxyServer) forwardToRemoteProxy(rw http.ResponseWriter, req *http.Request) {
    var remoteProxy net.Conn
    var err error

    remoteProxyAddr := appendPort(proxy.remoteProxyAddr.Host, proxy.remoteProxyAddr.Scheme)

    if proxy.remoteProxyAddr.Scheme == "https" {
        remoteProxy, err = tls.Dial("tcp", remoteProxyAddr, nil)
    } else {
        remoteProxy, err = net.Dial("tcp", remoteProxyAddr)
    }
    if err != nil {
        log.Printf("dial remote proxy %s failed: %v", remoteProxyAddr, err)
        http.Error(rw, err.Error(), http.StatusServiceUnavailable)
        return
    }

    client, _, _ := rw.(http.Hijacker).Hijack()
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
