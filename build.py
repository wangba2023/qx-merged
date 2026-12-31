#!/usr/bin/env python3
"""34 个公开规则源合并去重，按策略拆成三份 Quantumult X 清单：拒绝 / 直连 / 代理。"""
import collections, concurrent.futures, datetime, json, re, urllib.request

SOURCES = [
    ("https://raw.githubusercontent.com/Cats-Team/AdRules/main/qx.conf", "ad", "广告终结者"),
    ("https://raw.githubusercontent.com/neishe321/ios_rule_script/refs/heads/main/rule/QuantumultX/fanqie.list", "ad", "番茄"),
    ("https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/BanEasyList.list", "ad", "BanEasyList"),
    ("https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/BanEasyListChina.list", "ad", "BanEasyListChina"),
    ("https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/BanProgramAD.list", "ad", "BanProgramAD"),
    ("https://raw.githubusercontent.com/Hackl0us/SS-Rule-Snippet/master/Rulesets/Surge/Custom/ad-domains.list", "ad", "ad-domains"),
    ("https://raw.githubusercontent.com/Hackl0us/SS-Rule-Snippet/master/Rulesets/Surge/Custom/video-ad.list", "ad", "video-ad"),
    ("https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/reject.txt", "ad", "loyalsoldier-reject"),
    ("https://raw.githubusercontent.com/an0na/R/master/Filter/AdBlock.list", "ad", "AdBlock"),
    ("https://raw.githubusercontent.com/limbopro/Adblock4limbo/main/Adblock4limbo.list", "ad", "Adblock4limbo"),
    ("https://raw.githubusercontent.com/scomper/surge-list/master/adblock.list", "ad", "scomper-adblock"),
    ("https://raw.githubusercontent.com/scomper/surge-list/master/reject.list", "ad", "scomper-reject"),
    ("https://raw.githubusercontent.com/sve1r/Rules-For-Quantumult-X/develop/Rules/Advertising/AdReject.list", "ad", "AdReject"),
    ("https://raw.githubusercontent.com/sve1r/Rules-For-Quantumult-X/develop/Rules/Advertising/Hijacking.list", "hijack", "Hijacking"),
    ("https://ruleset.skk.moe/List/domainset/reject.conf", "ad", "skk-domainset"),
    ("https://ruleset.skk.moe/List/ip/reject.conf", "ad", "skk-ip"),
    ("https://ruleset.skk.moe/List/non_ip/reject-drop.conf", "ad", "skk-drop"),
    ("https://ruleset.skk.moe/List/non_ip/reject-no-drop.conf", "ad", "skk-no-drop"),
    ("https://ruleset.skk.moe/List/non_ip/reject.conf", "ad", "skk-nonip"),
    ("https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockqx.conf", "ad", "217heidai"),
    ("https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/AdvertisingTest/AdvertisingTest.list", "ad", "AdvertisingTest"),
    ("https://raw.githubusercontent.com/8680/GOODBYEADS/master/data/rules/qx.list", "ad", "GOODBYEADS"),
    ("https://gitlab.com/ioshkj/quantumultx/-/raw/main/list/MyBlockAds.list", "ad", "MyBlockAds"),
    ("https://limbopro.com/Adblock4limbo.list", "ad", "毒奶新版"),
    ("https://raw.githubusercontent.com/NobyDa/ND-AD/master/QuantumultX/AD_Block.txt", "ad", "AD_Block"),
    ("https://raw.githubusercontent.com/w37fhy/QuantumultX/master/Rules/Advertising.list", "ad", "广告拦截"),
    ("https://raw.githubusercontent.com/NobyDa/Script/master/Surge/AdRule.list", "ad", "NobyDa-AdRule"),
    ("https://raw.githubusercontent.com/w37fhy/QuantumultX/master/Rules/Hijacking.list", "hijack", "运营劫持"),
    ("https://raw.githubusercontent.com/w37fhy/QuantumultX/master/Rules/Tracking.list", "track", "隐私保护"),
    ("https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/GitHub/GitHub.list", "proxy", "GitHub"),
    ("https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/WeChat/WeChat.list", "direct", "微信"),
    ("https://raw.githubusercontent.com/Semporia/Quantumult-X/master/Filter/DouYin.list", "direct", "抖音"),
    ("https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/ChinaIPs/ChinaIPs.list", "direct", "ChinaIPs"),
    ("https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/China/China.list", "direct", "China"),
]

POLICY = {"ad": "reject", "hijack": "reject", "track": "reject", "direct": "direct", "proxy": "proxy"}
PRECEDENCE = {"protect": 4, "hijack": 3, "track": 3, "ad": 3, "proxy": 2, "direct": 1}
TYPE_RANK = {"host": 3, "host-suffix": 2, "host-keyword": 1, "ip-cidr": 2, "ip6-cidr": 2}

# 业务保护：抖音集卡/番茄启动/微信登录必需域名，置顶直连，避免被广告源误杀
PROTECT = [
    ("host", "microapp.bytedance.com"), ("host", "open-client.douyin.com"),
    ("host", "vas.snssdk.com"), ("host", "security.snssdk.com"), ("host", "mssdk-bu.snssdk.com"),
    ("host", "imapi2.snssdk.com"), ("host", "api3-normal-c.amemv.com"),
    ("host", "lf26-open-ma-pkg-sign.bytemastatic.com"), ("host", "lf3-developer.bytemastatic.com"),
    ("host", "lf9-app-pkg-sign.bytesmanager.com"),
    ("host", "webcast5-open-hl.douyin.com"), ("host", "webcast5-open-lf.douyin.com"),
    ("host", "webcast5-open-lq.douyin.com"),
    ("host", "minigame3-normal-lf.zijieapi.com"), ("host", "polaris5-normal-gl2.zijieapi.com"),
    ("host", "vcs-lf.zijieapi.com"), ("host", "welfare.zijieapi.com"),
    ("host-suffix", "weixin.qq.com"), ("host-suffix", "qlogo.cn"), ("host-suffix", "wx.qq.com"),
]

TYPE_MAP = {"DOMAIN": "host", "HOST": "host", "DOMAIN-SUFFIX": "host-suffix", "HOST-SUFFIX": "host-suffix",
            "DOMAIN-KEYWORD": "host-keyword", "HOST-KEYWORD": "host-keyword",
            "IP-CIDR": "ip-cidr", "IP6-CIDR": "ip6-cidr", "IP-CIDR6": "ip6-cidr"}
IP_TYPES = {"ip-cidr", "ip6-cidr"}
BAD = re.compile(r"[\s,/*?<>()\[\]{}|\\^$]")
DOMAIN_OK = re.compile(r"^[a-z0-9_.-]+$")


def fetch(item):
    url, group, note = item
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 qx-merge"})
        raw = urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "ignore")
        return note, group, raw, None
    except Exception as e:  # noqa: BLE001
        return note, group, "", str(e)


def parse(raw):
    out = set()
    for line in raw.splitlines():
        s = line.strip()
        if not s or s[0] in "#;!" or s.startswith("//") or s.startswith("["):
            continue
        if s in ("payload:", "---", ".data", "data"):
            continue
        if "," in s:
            parts = [p.strip() for p in s.split(",")]
            t = TYPE_MAP.get(parts[0].upper())
            if not t:
                continue
            v = parts[1].lower()
        else:
            if s.startswith("."):
                t, v = "host-suffix", s[1:].lower()
            elif DOMAIN_OK.match(s.lower()) and "." in s:
                t, v = "host", s.lower()
            else:
                continue
        if v.startswith("*."):
            t, v = "host-suffix", v[2:]
        v = v.lstrip(".")
        if not v:
            continue
        if t not in IP_TYPES:
            if BAD.search(v) or "/" in v or not DOMAIN_OK.match(v):
                continue
            if "." not in v and t != "host-keyword":
                continue
            if len(v) > 253:
                continue
        out.add((t, v))
    return out


def main():
    with concurrent.futures.ThreadPoolExecutor(12) as ex:
        results = list(ex.map(fetch, SOURCES))

    buckets = collections.defaultdict(set)
    per_source, failed = {}, []
    for note, group, raw, err in results:
        if err:
            failed.append(note)
            continue
        rs = parse(raw)
        per_source[note] = len(rs)
        buckets[group] |= rs

    chosen, collisions = {}, 0
    for group in ("protect", "hijack", "track", "ad", "proxy", "direct"):
        pool = set(PROTECT) if group == "protect" else buckets.get(group, set())
        for t, v in pool:
            cur = chosen.get(v)
            if cur is None:
                chosen[v] = (group, t)
            else:
                collisions += 1
                if PRECEDENCE.get(group, 0) > PRECEDENCE.get(cur[0], 0):
                    chosen[v] = (group, t)
                elif PRECEDENCE.get(group, 0) == PRECEDENCE.get(cur[0], 0) and TYPE_RANK.get(t, 0) > TYPE_RANK.get(cur[1], 0):
                    chosen[v] = (group, t)

    now = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8)))
    ts = f"{now:%Y-%m-%d %H:%M}"

    def rows_for(groups):
        return sorted((t, v) for v, (g, t) in chosen.items() if g in groups)

    def emit(policy, groups, title, desc, filename, first=None):
        rows = rows_for(groups)
        if first:
            head = sorted((t, v) for v, (g, t) in chosen.items() if g == first)
            hs = set(head)
            rows = head + [r for r in rows if r not in hs]
        lines = [f"#!name={title}", f"#!desc={desc}", f"# 更新时间：{ts} (UTC+8)",
                 f"# 共 {len(rows)} 条；策略 {policy}，可单独作为 filter_remote 引用"]
        lines += [f"{t}, {v}, {policy}, no-resolve" if t in IP_TYPES else f"{t}, {v}, {policy}" for t, v in rows]
        body = "\n".join(lines) + "\n"
        open(filename, "w", encoding="utf-8").write(body)
        return len(rows), len(body.encode())

    a = emit("reject", {"hijack", "track", "ad"}, "qx 清单 · 拒绝", "广告/运营劫持/隐私追踪", "qx-reject.list")
    b = emit("direct", {"protect", "direct"}, "qx 清单 · 直连", "中国 IP/微信/抖音 + 业务保护", "qx-direct.list", first="protect")
    c = emit("proxy", {"proxy"}, "qx 清单 · 代理", "需要走代理的分流", "qx-proxy.list")

    meta = {"updated": ts, "sources": len(SOURCES), "sources_ok": len(SOURCES) - len(failed),
            "failed": failed, "collapsed": collisions,
            "files": {"qx-reject.list": {"rules": a[0], "bytes": a[1]},
                      "qx-direct.list": {"rules": b[0], "bytes": b[1]},
                      "qx-proxy.list": {"rules": c[0], "bytes": c[1]}},
            "rules": a[0] + b[0] + c[0], "per_source": per_source}
    json.dump(meta, open("stats.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(json.dumps({k: v for k, v in meta.items() if k != "per_source"}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
