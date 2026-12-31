function main(config) {

  // ================================================================
  // Clash Mi / Mihomo Perfect-Rules v1.7
  //
  // Architecture:
  //
  //   Airport Subscription
  //          ↓
  //   Preserve Airport Basic Groups
  //          ↓
  //   Dynamic Region Groups
  //          ↓
  //   Perfect-Rules Service Groups
  //          ↓
  //   Remote Rule Providers
  //
  // JS:
  //   Responsible for configuration architecture
  //
  // GitHub Rule Providers:
  //   Responsible for actual routing rules
  //
  // Network Test:
  //   Follow airport's default manual selector
  //
  // ================================================================


  // ================================================================
  // 1. Basic configuration
  // ================================================================

  config["mixed-port"] = 7890;

  config["mode"] = "rule";

  config["unified-delay"] = true;

  config["tcp-concurrent"] = true;

  config["log-level"] = "error";

  // Keep DNS and TUN dual-stack coherent. DNS leak tests deliberately issue
  // AAAA queries; disabling only Mihomo DNS IPv6 while iOS keeps an IPv6
  // default route can leave those queries with the physical resolver.
  config["ipv6"] = true;

  config["allow-lan"] = false;

  config["find-process-mode"] = "always";

  config["keep-alive-interval"] = 30;

  config["keep-alive-idle"] = 30;

  config["disable-keep-alive"] = false;


  // ================================================================
  // 2. Profile
  // ================================================================

  config["profile"] = {

    "store-selected": true,

    "store-fake-ip": true

  };


  // mac.024657.xyz is the user's Mac mini at home.  Public DNS has only an
  // AAAA record (no A); routing it through a proxy node makes the node dial
  // back into the home IPv6 address, which fails (EOF) on nodes without a
  // working IPv6 path.  Pin it to the LAN address and route it DIRECT.
  if (
    !config["hosts"] ||
    typeof config["hosts"] !== "object" ||
    Array.isArray(config["hosts"])
  ) {

    config["hosts"] = {};

  }

  config["hosts"]["mac.024657.xyz"] = ["192.168.0.61"];


  // ================================================================
  // 3. DNS
  //
  // Public queries use AdGuard DNS over DoH for common ad/tracker blocking. Bootstrap remains encrypted numeric DoT. `respect-rules` makes the DNS
  // connection itself follow this profile's routing rules; the sole
  // unavoidable bootstrap path (proxy host names) is also encrypted.
  // ================================================================

  config["dns"] = {

    "enable": true,

    "listen": "0.0.0.0:53",

    "prefer-h3": false,

    // Match top-level IPv6 and return an IPv6 Fake-IP instead of allowing
    // the OS resolver to handle AAAA probes outside Mihomo.
    "ipv6": true,

    "enhanced-mode": "fake-ip",

    "fake-ip-range": "198.18.0.1/16",

    "fake-ip-range6": "fdfe:dcba:9876::1/64",

    // Whitelist the *only* names that must receive a real address. The
    // former blacklist included NTP, Apple and connectivity-test domains;
    // those bypass Fake-IP and can invoke a physical-interface resolver.
    // Rule mode makes every other name—including randomized DNS leak-test
    // hostnames—return Fake-IP and stay inside Mihomo's DNS/routing path.
    "fake-ip-filter-mode": "rule",

    "fake-ip-filter": [

      "DOMAIN,mac.024657.xyz,real-ip",
      "DOMAIN-SUFFIX,lan,real-ip",
      "DOMAIN-SUFFIX,local,real-ip",
      "DOMAIN-SUFFIX,localhost,real-ip",
      "DOMAIN-SUFFIX,home.arpa,real-ip",
      "GEOSITE,private,real-ip",
      "MATCH,fake-ip"

    ],

    // Bootstrap only resolver/proxy hostnames with encrypted numeric DoT
    // endpoints. No system DNS lookup is needed before the profile is ready.
    "default-nameserver": [

      "tls://1.1.1.1:853",
      "tls://9.9.9.9:853"

    ],

    // Send all resolver transports through the selected proxy path. Without
    // an explicit route tag, `respect-rules` can still let a DNS transport
    // match a direct CN rule, exposing it to the access network.
    "respect-rules": true,

    // Do not let local / system hosts introduce a resolver path outside this
    // DNS block.  DNS must be served only by the encrypted endpoints below.
    "use-hosts": true,
    "use-system-hosts": false,

    // All non-LAN queries use encrypted DNS over the selected proxy group.
    // `#一键代理` is Mihomo's resolver-dialer tag; the resolver connection is
    // therefore proxied even when its destination IP matches GEOIP,CN.
    "nameserver": [

      "https://dns.adguard-dns.com/dns-query#一键代理",
      "https://dns.adguard-dns.com/dns-query#一键代理"

    ],

    // Do not add a CN/private nameserver-policy here. Any real-IP exception
    // must not silently select an untagged/direct resolver. LAN hostnames are
    // retained above only for local reachability; public names all use the
    // proxied encrypted nameservers.

    // A proxy endpoint must be resolved before its proxy can connect. Use
    // encrypted numeric DoT endpoints and do not fall back to system DNS.
    "proxy-server-nameserver": [

      "tls://1.1.1.1:853",
      "tls://9.9.9.9:853"

    ],

    // Direct traffic must not invoke the system/ISP resolver. Its DNS is
    // encrypted and sent through the main proxy path as well.
    "direct-nameserver": [

      "https://dns.adguard-dns.com/dns-query#一键代理",
      "https://dns.adguard-dns.com/dns-query#一键代理"

    ],

    "direct-nameserver-follow-policy": true

  };


  // ================================================================
  // 4. TUN
  // ================================================================

  config["tun"] = {

    "enable": true,

    "device": "Clash Mi",

    // Mixed is the portable Mihomo TUN stack used by no-leak
    // overwrite profiles; it avoids the iOS route loop caused by manually
    // supplied route-address entries.
    "stack": "mixed",

    // Catch UDP and TCP DNS from every interface.  A single IPv4 UDP
    // entry leaves TCP DNS and IPv6-interface DNS able to bypass TUN.
    "dns-hijack": [

      "any:53",
      "tcp://any:53"

    ],

    "auto-route": true,

    // Keep the default route under the VPN for both address families. On iOS,
    // the Network Extension controls includeAllNetworks/enforceRoutes; those
    // app preferences must be enabled alongside this profile.
    "auto-detect-interface": true,

    // Do not leave a second physical route eligible while VPN/TUN is active.
    // This is the route-level guard for traffic that is not DNS (for example
    // WebRTC/STUN), which a DNS-only setting cannot contain.
    "strict-route": true,

    "endpoint-independent-nat": true,

    "mtu": 1500,

    "auto-redirect": false,

    // Keep LAN/private traffic out of the TUN entirely: on iOS a DIRECT rule
    // inside the tunnel still cannot reach 192.168.0.61 (host unreachable),
    // so private ranges must bypass the tunnel at the routing layer.
    "route-exclude-address": [

      "10.0.0.0/8",
      "172.16.0.0/12",
      "192.168.0.0/16",
      "fc00::/7",
      "fe80::/10"

    ],

    "disable-icmp-forwarding": true

  };


  // ================================================================
  // 5. Sniffer
  // ================================================================

  config["sniffer"] = {

    "enable": true,

    "parse-pure-ip": true,

    "force-dns-mapping": true,

    "override-destination": true,

    "sniff": {

      "HTTP": {

        "ports": [

          80,
          "8080-8880"

        ]

      },

      "TLS": {

        "ports": [

          443,
          8443

        ]

      },

      "QUIC": {

        "ports": [

          443,
          8443

        ]

      }

    },

    "skip-domain": [

      "mac.024657.xyz",
      "+.push.apple.com",
      "+.mijia.cloud"

    ]

  };


  // ================================================================
  // 6. NTP
  // ================================================================

  config["ntp"] = {

    "enable": true,

    "write-to-system": false,

    "server": "time.apple.com",

    "port": 123,

    "interval": 30

  };


  // ================================================================
  // 7. Original airport proxies
  // ================================================================

  var originalProxies = Array.isArray(config["proxies"])
    ? config["proxies"]
    : [];


  var proxyNames = [];

  originalProxies.forEach(function(proxy) {

    if (proxy && proxy.name) {

      proxyNames.push(proxy.name);

    }

  });


  // ================================================================
  // 8. Original airport proxy groups
  // ================================================================

  var originalGroups = Array.isArray(config["proxy-groups"])
    ? config["proxy-groups"]
    : [];


  // ================================================================
  // 9. Perfect-Rules icon CDN
  // ================================================================

  var iconBaseURL =
    "https://cdn.jsdelivr.net/gh/n0de-sudo/Perfect-Rules@main/Clash/icons/";


  var groupIcons = {

    "一键代理": "Proxy.png",

    "国内直连": "China.png",

    "AI": "AI.png",

    "YouTube": "YouTube.png",

    "Google": "Google.png",

    "GitHub": "GitHub.png",

    "网络检测": "Network-test.png",

    "Netflix": "Netflix.png",

    "Spotify": "Spotify.png",

    "Steam": "Steam.png",

    "Telegram": "Telegram.png",

    "TikTok": "TikTok.png",

    "Apple": "Apple.png",

    "Microsoft": "Microsoft.png",

    "香港": "Hong_Kong.png",

    "台湾": "Taiwan.png",

    "日本": "Japan.png",

    "新加坡": "Singapore.png",

    "韩国": "Korea.png",

    "美国": "United_States.png",

    "加拿大": "Other.png",

    "英国": "Other.png",

    "其他地区": "Other.png"

  };


  function getGroupIcon(name) {

    if (!groupIcons[name]) {

      return undefined;

    }

    return iconBaseURL + groupIcons[name];

  }


  // ================================================================
  // 10. Managed groups
  // ================================================================

  var managedGroups = {

    "一键代理": true,

    "国内直连": true,

    "AI": true,

    "YouTube": true,

    "Google": true,

    "GitHub": true,

    "网络检测": true,

    "Netflix": true,

    "Spotify": true,

    "Steam": true,

    "Telegram": true,

    "TikTok": true,

    "Apple": true,

    "Microsoft": true,

    "香港": true,

    "台湾": true,

    "日本": true,

    "新加坡": true,

    "韩国": true,

    "美国": true,

    "加拿大": true,

    "英国": true,

    "其他地区": true

  };


  // ================================================================
  // 11. Built-in targets
  // ================================================================

  var builtinTargets = {

    "DIRECT": true,

    "REJECT": true,

    "REJECT-DROP": true,

    "PASS": true,

    "COMPATIBLE": true,

    "GLOBAL": true

  };


  // ================================================================
  // 12. Business group detection
  // ================================================================

  function isBusinessGroupName(name) {

    if (!name) {

      return false;

    }

    var text = String(name);


    var patterns = [

      /ai/i,

      /openai/i,

      /chatgpt/i,

      /claude/i,

      /gemini/i,

      /netflix/i,

      /disney/i,

      /disney\+/i,

      /youtube/i,

      /google/i,

      /github/i,

      /spotify/i,

      /steam/i,

      /tiktok/i,

      /telegram/i,

      /twitter/i,

      /x\.com/i,

      /facebook/i,

      /instagram/i,

      /流媒体/i,

      /媒体/i,

      /影音/i,

      /视频/i,

      /游戏/i,

      /游戏专用/i,

      /机场专用/i,

      /节点分流/i

    ];


    for (var i = 0; i < patterns.length; i++) {

      if (patterns[i].test(text)) {

        return true;

      }

    }


    return false;

  }


  // ================================================================
  // 13. Auto-select detection
  // ================================================================

  function isAutoSelectGroup(name) {

    if (!name) {

      return false;

    }


    return (

      /自动选择/i.test(name) ||

      /auto[\s_-]*select/i.test(name) ||

      /auto[\s_-]*test/i.test(name) ||

      /测速/i.test(name)

    );

  }


  // ================================================================
  // 14. Failover detection
  // ================================================================

  function isFailoverGroup(name) {

    if (!name) {

      return false;

    }


    return (

      /故障转移/i.test(name) ||

      /failover/i.test(name) ||

      /fallback/i.test(name)

    );

  }


  // ================================================================
  // 15. All-node detection
  // ================================================================

  function isAllNodeName(name) {

    if (!name) {

      return false;

    }


    return (

      /全部节点/i.test(name) ||

      /所有节点/i.test(name) ||

      /全部/i.test(name) ||

      /all[\s_-]*nodes?/i.test(name) ||

      /all[\s_-]*proxies?/i.test(name)

    );

  }


  function getProxyComposition(group) {

    var result = {

      total: 0,

      actualNodes: 0,

      groups: 0,

      builtin: 0,

      unknown: 0

    };


    if (

      !group ||

      !Array.isArray(group.proxies)

    ) {

      return result;

    }


    result.total =
      group.proxies.length;


    group.proxies.forEach(function(item) {

      if (!item) {

        return;

      }


      if (proxyNames.indexOf(item) !== -1) {

        result.actualNodes++;

        return;

      }


      if (builtinTargets[item]) {

        result.builtin++;

        return;

      }


      var referencedGroup =
        originalGroups.some(function(g) {

          return (

            g &&

            g.name === item

          );

        });


      if (referencedGroup) {

        result.groups++;

        return;

      }


      result.unknown++;

    });


    return result;

  }


  function isAllNodesGroup(group) {

    if (!group || !group.name) {

      return false;

    }


    var name =
      String(group.name);


    if (isAllNodeName(name)) {

      return true;

    }


    if (isBusinessGroupName(name)) {

      return false;

    }


    var composition =
      getProxyComposition(group);


    if (composition.total === 0) {

      return false;

    }


    if (composition.actualNodes < 2) {

      return false;

    }


    var ratio =
      composition.actualNodes /
      composition.total;


    if (ratio < 0.3) {

      return false;

    }


    if (composition.groups > 0) {

      if (composition.actualNodes >= 5) {

        return true;

      }

      return false;

    }


    return true;

  }


  // ================================================================
  // 16. Preserve airport basic groups
  //
  // IMPORTANT:
  //
  // v1.5.1 fixed the problem where "九云" disappeared.
  //
  // Never force hidden=true.
  // ================================================================

  var preservedGroups = [];


  originalGroups.forEach(function(group) {

    if (!group || !group.name) {

      return;

    }


    if (managedGroups[group.name]) {

      return;

    }


    var isBasic =

      isAutoSelectGroup(group.name) ||

      isFailoverGroup(group.name) ||

      isAllNodesGroup(group);


    if (!isBasic) {

      return;

    }


    var copied =
      JSON.parse(JSON.stringify(group));


    // Keep airport group visible.

    delete copied["hidden"];


    preservedGroups.push(copied);

  });


  // ================================================================
  // 17. Convert airport Auto-Select groups to URL-Test
  // ================================================================

  preservedGroups.forEach(function(group) {

    if (!group || !group.name) {

      return;

    }


    if (!isAutoSelectGroup(group.name)) {

      return;

    }


    group.type = "url-test";


    group.proxies =
      proxyNames.slice();


    group.url =
      "https://www.gstatic.com/generate_204";


    group.interval = 300;


    group.timeout = 5000;


    group.tolerance = 50;


    group.lazy = true;


    group["max-failed-times"] = 3;


    group["expected-status"] = 204;


    delete group["disable-udp"];

    delete group["strategy"];

  });


  // ================================================================
  // 18. Find airport default manual selector
  //
  // Purpose:
  //
  //   Network Test
  //       ↓
  //   Airport Default Selector
  //       ↓
  //   User-selected node
  //
  // Example:
  //
  //   网络检测
  //       ↓
  //      九云
  //       ↓
  //      台湾节点
  //
  // Do NOT hardcode "九云".
  // ================================================================

  function findDefaultAirportGroup() {

    var candidates = [];


    originalGroups.forEach(function(group) {

      if (!group || !group.name) {

        return;

      }


      var name =
        String(group.name);


      // Ignore groups managed by Perfect-Rules.

      if (managedGroups[name]) {

        return;

      }


      // Ignore automatic groups.

      if (isAutoSelectGroup(name)) {

        return;

      }


      // Ignore failover groups.

      if (isFailoverGroup(name)) {

        return;

      }


      // Ignore obvious business groups.

      if (isBusinessGroupName(name)) {

        return;

      }


      if (group.type !== "select") {

        return;

      }


      var composition =
        getProxyComposition(group);


      if (composition.actualNodes < 2) {

        return;

      }


      candidates.push({

        group: group,

        score: 0,

        index: candidates.length

      });

    });


    // --------------------------------------------------------------
    // Prefer an all-node manual selector.
    //
    // This matches common airport structures such as:
    //
    //   九云
    //   节点
    //   全部节点
    //
    // where the group directly contains many actual proxy nodes.
    // --------------------------------------------------------------

    for (var i = 0; i < candidates.length; i++) {

      if (isAllNodesGroup(candidates[i].group)) {

        return candidates[i].group.name;

      }

    }


    // --------------------------------------------------------------
    // Fallback:
    //
    // Use the first suitable manual select group.
    // --------------------------------------------------------------

    if (candidates.length > 0) {

      return candidates[0].group.name;

    }


    return null;

  }


  var defaultAirportGroup =
    findDefaultAirportGroup();


  // ================================================================
  // 19. Remote Rule Provider base URL
  // ================================================================

  var ruleBaseURL =
    "https://cdn.jsdelivr.net/gh/n0de-sudo/Perfect-Rules@main/Clash/rules/";


  // ================================================================
  // 20. Rule Provider factory
  // ================================================================

  function createRuleProvider(filename) {

    return {

      "type": "http",

      "behavior": "classical",

      "format": "yaml",

      "url": ruleBaseURL + filename,

      "path": "./rules/" + filename,

      "interval": 86400

    };

  }


  // ================================================================
  // 21. Remote Rule Providers
  //
  // GitHub repository:
  //
  // n0de-sudo/Perfect-Rules
  //
  // ================================================================

  config["rule-providers"] = {

    "AI":
      createRuleProvider("ai.yaml"),

    "YouTube":
      createRuleProvider("youtube.yaml"),

    "Google":
      createRuleProvider("google.yaml"),

    "GitHub":
      createRuleProvider("github.yaml"),

    "Netflix":
      createRuleProvider("netflix.yaml"),

    "Spotify":
      createRuleProvider("spotify.yaml"),

    "Steam":
      createRuleProvider("steam.yaml"),

    "Telegram":
      createRuleProvider("telegram.yaml"),

    "TikTok":
      createRuleProvider("tiktok.yaml"),

    "Apple":
      createRuleProvider("apple.yaml"),

    "Microsoft":
      createRuleProvider("microsoft.yaml"),

    "NetworkTest":
      createRuleProvider("network-test.yaml")

  };


  // ================================================================
  // 22. Region detection
  // ================================================================

  var regionPatterns = {

    "香港": [

      /香港/i,

      /\bHK\b/i,

      /HKG/i,

      /Hong\s*Kong/i,

      /HongKong/i

    ],


    "台湾": [

      /台湾/i,

      /台灣/i,

      /\bTW\b/i,

      /TPE/i,

      /KHH/i,

      /TSA/i,

      /Taiwan/i,

      /Taipei/i

    ],


    "日本": [

      /日本/i,

      /\bJP\b/i,

      /NRT/i,

      /HND/i,

      /KIX/i,

      /CTS/i,

      /FUK/i,

      /Japan/i,

      /Tokyo/i,

      /Osaka/i

    ],


    "新加坡": [

      /新加坡/i,

      /\bSG\b/i,

      /SIN/i,

      /XSP/i,

      /Singapore/i

    ],


    "韩国": [

      /韩国/i,

      /韓國/i,

      /\bKR\b/i,

      /ICN/i,

      /GMP/i,

      /PUS/i,

      /Korea/i,

      /Seoul/i

    ],


    "美国": [

      /美国/i,

      /\bUS\b/i,

      /\bUSA\b/i,

      /LAX/i,

      /SFO/i,

      /JFK/i,

      /SJC/i,

      /United\s*States/i,

      /America/i,

      /Los\s*Angeles/i,

      /San\s*Jose/i,

      /New\s*York/i

    ],


    "加拿大": [

      /加拿大/i,

      /Canada/i,

      /Toronto/i,

      /Vancouver/i,

      /Montreal/i

    ],


    "英国": [

      /英国/i,

      /UK/i,

      /United\s*Kingdom/i,

      /England/i,

      /London/i,

      /Manchester/i

    ]

  };


  function detectRegion(proxyName) {

    for (var region in regionPatterns) {

      if (!regionPatterns.hasOwnProperty(region)) {

        continue;

      }


      var patterns =
        regionPatterns[region];


      for (var i = 0; i < patterns.length; i++) {

        if (patterns[i].test(proxyName)) {

          return region;

        }

      }

    }


    return "其他地区";

  }


  // ================================================================
  // 23. Build region node lists
  // ================================================================

  var regionNodes = {

    "香港": [],

    "台湾": [],

    "日本": [],

    "新加坡": [],

    "韩国": [],

    "美国": [],

    "加拿大": [],

    "英国": [],

    "其他地区": []

  };


  originalProxies.forEach(function(proxy) {

    if (!proxy || !proxy.name) {

      return;

    }


    var region =
      detectRegion(String(proxy.name));


    regionNodes[region].push(

      proxy.name

    );

  });


  // ================================================================
  // 24. Region order
  // ================================================================

  var regionOrder = [

    "香港",

    "台湾",

    "日本",

    "新加坡",

    "韩国",

    "美国",

    "加拿大",

    "英国",

    "其他地区"

  ];


  // ================================================================
  // 25. Create region URL-Test groups
  // ================================================================

  var regionGroups = [];


  regionOrder.forEach(function(region) {

    var nodes =
      regionNodes[region];


    if (

      !nodes ||

      nodes.length === 0

    ) {

      return;

    }


    var group = {

      "name": region,

      "type": "url-test",

      "proxies": nodes,

      "url":
        "https://www.gstatic.com/generate_204",

      "interval": 300,

      "timeout": 5000,

      "tolerance": 50,

      "lazy": true,

      "max-failed-times": 3,

      "expected-status": 204

    };


    var icon =
      getGroupIcon(region);


    if (icon) {

      group["icon"] = icon;

    }


    regionGroups.push(group);

  });


  var availableRegions =
    regionGroups.map(function(group) {

      return group.name;

    });


  // ================================================================
  // 26. Domestic Direct
  // ================================================================

  var domesticDirectGroup = {

    "name": "国内直连",

    "type": "select",

    "proxies": [

      "DIRECT"

    ]

  };


  var domesticIcon =
    getGroupIcon("国内直连");


  if (domesticIcon) {

    domesticDirectGroup["icon"] =
      domesticIcon;

  }


  // ================================================================
  // 27. One-click Proxy
  // ================================================================

  var mainSelector = {

    "name": "一键代理",

    "type": "select",

    "proxies":
      availableRegions.concat([

        "国内直连"

      ])

  };


  var mainIcon =
    getGroupIcon("一键代理");


  if (mainIcon) {

    mainSelector["icon"] =
      mainIcon;

  }


  // ================================================================
  // 28. Service groups
  // ================================================================

  function createBusinessGroup(name) {

    var group = {

      "name": name,

      "type": "select",

      "proxies":
        availableRegions.concat([

          "国内直连"

        ])

    };


    var icon =
      getGroupIcon(name);


    if (icon) {

      group["icon"] = icon;

    }


    return group;

  }


  var businessGroups = [

    createBusinessGroup("AI"),

    createBusinessGroup("YouTube"),

    createBusinessGroup("Google"),

    createBusinessGroup("GitHub"),

    createBusinessGroup("Netflix"),

    createBusinessGroup("Spotify"),

    createBusinessGroup("Steam"),

    createBusinessGroup("Telegram"),

    createBusinessGroup("TikTok"),

    createBusinessGroup("Apple"),

    createBusinessGroup("Microsoft")

  ];


  // ================================================================
  // 29. Network Test
  //
  // IMPORTANT:
  //
  // Network Test follows the airport's default manual selector.
  //
  // Example:
  //
  //   九云
  //      ↓
  //   台湾节点
  //
  // Network Test:
  //
  //   网络检测
  //      ↓
  //     九云
  //      ↓
  //   台湾节点
  //
  // Therefore the network diagnostic websites will test the same
  // outbound proxy selected by the user in the airport's default
  // manual selector.
  //
  // ================================================================

  var networkTestGroup = {

    "name": "网络检测",

    "type": "select",

    "proxies": []

  };


  if (defaultAirportGroup) {

    networkTestGroup["proxies"] = [

      defaultAirportGroup

    ];

  } else {

    // Fallback:
    //
    // If no suitable airport manual selector can be detected,
    // follow the Perfect-Rules main selector instead.

    networkTestGroup["proxies"] = [

      "一键代理"

    ];

  }


  var networkTestIcon =
    getGroupIcon("网络检测");


  if (networkTestIcon) {

    networkTestGroup["icon"] =
      networkTestIcon;

  }


  // ================================================================
  // 30. Final proxy-group list
  //
  // IMPORTANT:
  //
  // Airport groups are preserved.
  //
  // Example:
  //
  //   九云
  //
  // remains visible.
  //
  // Network Test follows the airport default selector.
  //
  // ================================================================

  config["proxy-groups"] =

    preservedGroups

      .concat(businessGroups)

      .concat([

        networkTestGroup

      ])

      .concat(regionGroups)

      .concat([

        domesticDirectGroup,

        mainSelector

      ]);


  // ================================================================
  // 31. Routing rules
  //
  // IMPORTANT:
  //
  // Rule Providers are deliberately ordered:
  //
  // NetworkTest
  // AI
  // YouTube
  // Google
  // GitHub
  // Netflix
  // Spotify
  // Steam
  // Telegram
  // TikTok
  // Apple
  // Microsoft
  // CN / Private
  // MATCH
  //
  // YouTube MUST be before Google.
  //
  // ================================================================

  config["rules"] = [

    // --------------------------------------------------------------
    // Private / LAN
    // --------------------------------------------------------------

    // mac.024657.xyz is the Mac mini at home (LAN 192.168.0.61, see hosts
    // above).  It must go DIRECT: via a proxy node the fake-ip connection
    // is dialed back to the home IPv6 address and dies with EOF.  The exact
    // DOMAIN rule wins over the 024657.xyz suffix rule below, so the other
    // subdomains (sb. etc.) keep using the proxy.
    "DOMAIN,mac.024657.xyz,DIRECT",

    // RustDesk (self-hosted on the Mac): signalling/relay must not be proxied.
    "DOMAIN-SUFFIX,rustdesk.com,DIRECT",

    "DST-PORT,21115-21119,DIRECT",

    "DOMAIN-SUFFIX,024657.xyz,一键代理",

    "DOMAIN-SUFFIX,lan,DIRECT",

    "DOMAIN-SUFFIX,local,DIRECT",

    "DOMAIN-SUFFIX,localhost,DIRECT",

    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",

    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",

    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",

    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",


    // --------------------------------------------------------------
    // Network Test
    // --------------------------------------------------------------

    "RULE-SET,NetworkTest,网络检测",


    // --------------------------------------------------------------
    // AI
    // --------------------------------------------------------------

    "RULE-SET,AI,AI",


    // --------------------------------------------------------------
    // YouTube
    //
    // MUST be before Google.
    // --------------------------------------------------------------

    "RULE-SET,YouTube,YouTube",


    // --------------------------------------------------------------
    // Google
    // --------------------------------------------------------------

    "RULE-SET,Google,Google",


    // --------------------------------------------------------------
    // GitHub
    // --------------------------------------------------------------

    "RULE-SET,GitHub,GitHub",


    // --------------------------------------------------------------
    // Netflix
    // --------------------------------------------------------------

    "RULE-SET,Netflix,Netflix",


    // --------------------------------------------------------------
    // Spotify
    // --------------------------------------------------------------

    "RULE-SET,Spotify,Spotify",


    // --------------------------------------------------------------
    // Steam
    // --------------------------------------------------------------

    "RULE-SET,Steam,Steam",


    // --------------------------------------------------------------
    // Telegram
    // --------------------------------------------------------------

    "RULE-SET,Telegram,Telegram",


    // --------------------------------------------------------------
    // TikTok
    // --------------------------------------------------------------

    "RULE-SET,TikTok,TikTok",


    // --------------------------------------------------------------
    // Apple
    // --------------------------------------------------------------

    "RULE-SET,Apple,Apple",


    // --------------------------------------------------------------
    // Microsoft
    // --------------------------------------------------------------

    "RULE-SET,Microsoft,Microsoft",


    // --------------------------------------------------------------
    // Private
    // --------------------------------------------------------------

    "GEOSITE,private,国内直连",

    "GEOIP,private,国内直连,no-resolve",


    // --------------------------------------------------------------
    // China
    // --------------------------------------------------------------

    "GEOSITE,cn,国内直连",

    "GEOIP,cn,国内直连,no-resolve",


    // --------------------------------------------------------------
    // Final
    // --------------------------------------------------------------

    "MATCH,一键代理"

  ];


  // ================================================================
  // 32. Return generated config
  // ================================================================

  return config;

}
