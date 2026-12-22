package main

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Routing is opt-in so existing node-only subscription URLs keep their meaning.
type subscriptionOptions struct {
	Routing string
	Ads     bool
}

func subscriptionQuery(q url.Values) (string, subscriptionOptions, error) {
	format := q.Get("format")
	o := subscriptionOptions{Routing: q.Get("routing"), Ads: q.Get("ads") == "1"}
	if !slices.Contains([]string{"", "base64", "raw", "clash", "sing-box", "shadowrocket"}, format) {
		return "", o, fmt.Errorf("不支持的订阅格式")
	}
	if !slices.Contains([]string{"", "cn", "global"}, o.Routing) || !slices.Contains([]string{"", "0", "1"}, q.Get("ads")) {
		return "", o, fmt.Errorf("routing 须为 cn 或 global，ads 须为 0 或 1")
	}
	if format == "shadowrocket" && o.Routing == "" {
		o.Routing = "cn"
	}
	if o.Routing != "" && !slices.Contains([]string{"clash", "sing-box", "shadowrocket"}, format) || o.Ads && o.Routing == "" {
		return "", o, fmt.Errorf("分流参数仅用于完整客户端配置；节点订阅请省略 routing 和 ads")
	}
	return format, o, nil
}

const (
	clientSelect = "节点选择"
	clientDirect = "直接连接"
	metaRules    = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/"
	rocketRules  = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Shadowrocket/"
)

var clientServices = []struct{ rule, label string }{
	{"youtube", "视频·YouTube"},
	{"netflix", "视频·Netflix"},
	{"openai", "AI·OpenAI"},
}

var privateNetworks = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"::1/128", "fc00::/7", "fe80::/10",
}

func singBoxClient(nodes []M, o subscriptionOptions) M {
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		names = append(names, n["tag"].(string))
	}
	outs := append([]M{{"type": "selector", "tag": clientSelect, "outbounds": names, "default": names[0]}}, nodes...)
	outs = append(outs, M{"type": "direct", "tag": clientDirect})
	sets := []M{}
	addSet := func(kind, name string) string {
		tag := kind + "-" + name
		sets = append(sets, M{"type": "remote", "tag": tag, "format": "binary", "url": metaRules + "sing/geo/" + kind + "/" + name + ".srs", "http_client": M{"detour": clientSelect}, "update_interval": "1d"})
		return tag
	}
	rules := []M{
		{"action": "sniff"},
		{"protocol": "dns", "action": "hijack-dns"},
		{"ip_cidr": privateNetworks, "action": "route", "outbound": clientDirect},
		{"domain_suffix": []string{"localhost", "local", "lan"}, "action": "route", "outbound": clientDirect},
	}
	dnsRules := []M{{"domain_suffix": []string{"localhost", "local", "lan"}, "action": "route", "server": "系统DNS"}}
	if o.Ads {
		tag := addSet("geosite", "category-ads-all")
		rules = append(rules, M{"rule_set": tag, "action": "reject"})
		dnsRules = append(dnsRules, M{"rule_set": tag, "action": "reject"})
	}
	if o.Routing == "cn" {
		for _, service := range clientServices {
			tag := addSet("geosite", service.rule)
			choices := append([]string{clientSelect}, names...)
			outs = append(outs, M{"type": "selector", "tag": service.label, "outbounds": choices, "default": clientSelect})
			rules = append(rules, M{"rule_set": tag, "action": "route", "outbound": service.label})
			// Keep service exceptions ahead of the broad China domain list in DNS too.
			dnsRules = append(dnsRules, M{"rule_set": tag, "action": "route", "server": "远程DNS"})
		}
		cn := addSet("geosite", "cn")
		ip := addSet("geoip", "cn")
		rules = append(rules, M{"rule_set": cn, "action": "route", "outbound": clientDirect}, M{"action": "resolve"}, M{"rule_set": ip, "action": "route", "outbound": clientDirect})
		dnsRules = append(dnsRules, M{"rule_set": cn, "action": "route", "server": "本地DNS"})
	}
	return M{
		"log": M{"level": "warn"},
		"dns": M{
			"servers": []M{
				{"type": "local", "tag": "系统DNS"},
				{"type": "udp", "tag": "本地DNS", "server": "223.5.5.5"},
				{"type": "https", "tag": "远程DNS", "server": "1.1.1.1", "path": "/dns-query", "detour": clientSelect},
			},
			"rules": dnsRules, "final": "远程DNS", "strategy": "prefer_ipv4", "reverse_mapping": true,
		},
		"inbounds": []M{
			{"type": "tun", "tag": "tun-in", "address": []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"}, "auto_route": true, "strict_route": true},
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080},
		},
		"outbounds":    outs,
		"route":        M{"rules": rules, "rule_set": sets, "final": clientSelect, "auto_detect_interface": true, "default_domain_resolver": "本地DNS"},
		"experimental": M{"cache_file": M{"enabled": true}, "clash_api": M{"external_controller": "127.0.0.1:9090"}},
	}
}

func clashClient(nodes []M, o subscriptionOptions) M {
	// Model instance names are ASCII; this namespace cannot collide with a group
	// or built-in policy such as DIRECT, REJECT or GLOBAL.
	proxies := make([]M, 0, len(nodes))
	names := make([]string, 0, len(nodes))
	for _, node := range nodes {
		n := clone(node)
		n["name"] = "节点·" + n["name"].(string)
		proxies = append(proxies, n)
		names = append(names, n["name"].(string))
	}
	groups := []M{{"name": clientSelect, "type": "select", "proxies": names}}
	providers := M{}
	addSet := func(kind, name string) string {
		tag := kind + "-" + name
		behavior := "domain"
		if kind == "geoip" {
			behavior = "ipcidr"
		}
		providers[tag] = M{"type": "http", "behavior": behavior, "format": "yaml", "url": metaRules + "meta/geo/" + kind + "/" + name + ".yaml", "path": "./rules/agent-next-" + tag + ".yaml", "interval": 86400, "proxy": clientSelect}
		return tag
	}
	rules := []string{"DOMAIN-SUFFIX,localhost,DIRECT", "DOMAIN-SUFFIX,local,DIRECT", "DOMAIN-SUFFIX,lan,DIRECT"}
	for _, network := range privateNetworks {
		kind := "IP-CIDR"
		if strings.Contains(network, ":") {
			kind = "IP-CIDR6"
		}
		rules = append(rules, kind+","+network+",DIRECT,no-resolve")
	}
	if o.Ads {
		rules = append(rules, "RULE-SET,"+addSet("geosite", "category-ads-all")+",REJECT")
	}
	dnsPolicy := M{"+.local": "system", "+.lan": "system", "localhost": "system"}
	if o.Routing == "cn" {
		for _, service := range clientServices {
			tag := addSet("geosite", service.rule)
			groups = append(groups, M{"name": service.label, "type": "select", "proxies": append([]string{clientSelect}, names...)})
			rules = append(rules, "RULE-SET,"+tag+","+service.label)
		}
		cn := addSet("geosite", "cn")
		rules = append(rules, "RULE-SET,"+cn+",DIRECT", "RULE-SET,"+addSet("geoip", "cn")+",DIRECT")
		dnsPolicy["rule-set:"+cn] = []string{"https://223.5.5.5/dns-query"}
	}
	rules = append(rules, "MATCH,"+clientSelect)
	return M{
		"mixed-port": 7890, "allow-lan": false, "bind-address": "127.0.0.1", "mode": "rule", "log-level": "warning", "ipv6": true,
		"proxies": proxies, "proxy-groups": groups, "rule-providers": providers, "rules": rules,
		"profile": M{"store-selected": true},
		"dns": M{
			"enable": true, "listen": "127.0.0.1:1053", "ipv6": true, "enhanced-mode": "redir-host", "respect-rules": true,
			"default-nameserver": []string{"223.5.5.5"}, "proxy-server-nameserver": []string{"https://223.5.5.5/dns-query"},
			"nameserver": []string{"https://1.1.1.1/dns-query"}, "nameserver-policy": dnsPolicy,
		},
	}
}

// Shadowrocket imports its node subscription and configuration separately.
// PROXY refers to the node selected in the app; this file contains no credentials.
func shadowrocketClient(o subscriptionOptions) []byte {
	lines := []string{
		"# Agent Next: import nodes separately, then enable this configuration.",
		"[General]", "bypass-system = true", "ipv6 = true",
		"dns-server = system", "skip-proxy = localhost, *.local, *.lan, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16",
		"", "[Rule]", "DOMAIN-SUFFIX,localhost,DIRECT", "DOMAIN-SUFFIX,local,DIRECT", "DOMAIN-SUFFIX,lan,DIRECT",
	}
	for _, network := range privateNetworks {
		kind := "IP-CIDR"
		if strings.Contains(network, ":") {
			kind = "IP-CIDR6"
		}
		lines = append(lines, kind+","+network+",DIRECT,no-resolve")
	}
	if o.Ads {
		lines = append(lines, "DOMAIN-SET,"+rocketRules+"AdvertisingLite/AdvertisingLite_Domain.list,REJECT")
	}
	if o.Routing == "cn" {
		for _, name := range []string{"YouTube", "Netflix", "OpenAI"} {
			lines = append(lines, "RULE-SET,"+rocketRules+name+"/"+name+".list,PROXY")
		}
		lines = append(lines, "DOMAIN-SET,"+rocketRules+"ChinaMax/ChinaMax_Domain.list,DIRECT", "GEOIP,CN,DIRECT")
	}
	lines = append(lines, "FINAL,PROXY", "", "[Host]", "localhost = 127.0.0.1", "")
	return []byte(strings.Join(lines, "\n"))
}
