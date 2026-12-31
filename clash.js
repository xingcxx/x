/**
 * 名称： Chunlion_Rule-Set_DNS-Leak 覆写脚本（修复与规范化版）
 * 说明： 基于 Mihomo 内核客户端 Merge 覆写脚本修复整理。
 *
 * 主要修复：
 *  1. 修复「油管自动」误复制「其他自动」负向正则导致主流节点全部被排除、YouTube 被 REJECT 的严重 Bug。
 *  2. 消除重复的地区/其他正则，统一由 REGION_PATTERNS 派生；修正「美国」\bNA\b 误匹配，补齐常见欧洲地区。
 *  3. 修复「browserleaks.com」「ls.apple.com」被前序规则遮蔽成为死规则的问题。
 *  4. 启用 coreProviders，避免 cn/private 规则集冷启动依赖未测活 url-test 代理形成死锁。
 *  5. 全局上游改为纯 IP DoH/DoT（移除未预置 hosts 的 dns.google 域名形式），真正避免 bootstrap 查询。
 *  6. 修复 collectPrivateNameservers 对 IPv6 字面量截断、保留旧 #代理组 后缀及子串误杀的问题。
 *  7. 收紧 preserveUnknown 透传策略，并调整 hosts 合并顺序，避免外部配置覆盖脚本关键映射。
 *  8. 修正 proxy-providers 空值崩溃、移除硬编码弱密码 '123456'、剥离个人域名/IP/IPv6 前缀至 USER_OPTIONS。
 *  9. 统一注释与实际配置：ipv6、tun.stack、strict-route、mtu、LAN-DIRECT、Apple Intelligence 规则语义。
 * 10. 规则集下载源改 fastly.jsdelivr.net 镜像并全部直连拉取，修复 cdn.jsdelivr.net 国内直连 TLS 失败。
 * 11. 修正 fallback 组 interval: 0 导致无法定期探测恢复、excludeInfoFilter 误伤「专线」等正常节点、
 *     AI Services 默认选「一键代理」可能绕回香港、UDP 443 组合规则触发 IP 规则集解析等问题。
 */

// ==================== 用户可选项（按需修改，默认值偏向安全防泄漏） ====================
const USER_OPTIONS = {
  // 是否保留原配置已有的基础监听设置（mixed-port / allow-lan / bind-address / log-level / external-controller），缺失时才填入安全默认值。
  preserveBaseNetworkSettings: true,
  // 控制面板 secret。留空时仅保留原配置中已有的非空且非弱口令 secret，不强制注入 '123456'。
  controllerSecret: '',
  // 是否开启 IPv6（同时控制顶层 ipv6 与 dns.ipv6）。防泄漏默认关闭。
  enableIpv6: false,
  // TUN 协议栈：'gvisor' 最可靠（避免部分客户端 TCP/UDP 分裂绕过），也可按需改为 'system' / 'mixed'。
  tunStack: 'gvisor',
  // Windows/Linux 多网卡防泄漏建议开启；如影响 VirtualBox 等虚拟网卡可改为 false。
  strictRoute: true,
  // TUN MTU。设为 null 使用内核默认值；PPPoE/嵌套隧道建议 1400，避免 1500 分片黑洞。
  tunMtu: 1400,
  // 是否在路由层排除私网地址（开启后 iOS/macOS 局域网路由器 DNS 可能绕过 TUN dns-hijack）。
  excludeLanRoutes: false,
  // 是否允许无域名/无进程限定的 RustDesk 端口 21115-21119 全局直连。
  enableRustdeskPorts: false,
  // 是否将所有 UDP 500/4500 流量送往 VoWiFi 组（会劫持标准 IPSec/IKEv2 VPN）。
  hijackIpsecForVoWiFi: false,
  // 是否启用国内大厂/三大运营商 IP-ASN 直连兜底（依赖本地 ASN.mmdb，且含部分海外云 ASN）。
  enableCnAsnDirect: false,
  // 是否在「油管自动」中排除 Hysteria/Hy2 节点。
  excludeHysteriaForYoutube: true,
  // 是否屏蔽全局非国内/非私有 UDP 3478/19302（防 WebRTC 泄漏，但会影响部分语音通话与 P2P 游戏）。
  blockStun: true,
  // 是否保留原配置中的未知域名 hosts / proxy-server-nameserver-policy（仅适用于 http/file provider）。
  // 默认 false 以防旧订阅污染；确认订阅可信且含必需自定义节点映射时可设为 true。
  preserveUnknownMappings: false,
  // 可选：个人自定义 hosts（如 { 'mac.example.com': ['192.168.1.10'] }）。
  localHosts: {},
  // 可选：个人自定义前置规则（如 ['DOMAIN,sb.example.com,一键代理', 'IP-CIDR6,2001:db8::/64,DIRECT,no-resolve']）。
  customTopRules: [],
  // 可选：额外跳过嗅探的域名（如 ['+.example.com']）。
  extraSkipSniffDomains: [],
  // 可选：额外跳过 fake-ip 的域名（如 ['+.example.com']）。
  extraFakeIpFilter: [],
};

// ==================== 地区正则单一数据源（避免多处复制漂移） ====================
const REGION_CONFIGS = [
  {
    name: '香港',
    icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Hongkong(3).png',
    pattern: '香港|🇭🇰|\\bHK\\b|Hong(?:\\s?Kong)?|\\bHKG\\b|\\bHKT\\b|\\bHKBN\\b',
  },
  {
    name: '台湾',
    icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/taiwan(4).png',
    pattern: '台湾|台灣|🇹🇼|\\bTW\\b|\\bTPE\\b|\\bTSA\\b|\\bKHH\\b|Taiwan|Taipei|Kaohsiung',
  },
  {
    name: '日本',
    icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Japan(2).png',
    pattern: '日本|🇯🇵|\\bJP\\b|Japan|Tokyo|Osaka|Fukuoka|\\bTYO\\b|\\bOSA\\b|\\bNRT\\b|\\bHND\\b|\\bKIX\\b|\\bCTS\\b|\\bFUK\\b',
  },
  {
    name: '韩国',
    icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/Korea(2).png',
    pattern: '韩国|韓國|🇰🇷|首尔|首爾|\\bKR\\b|\\bKOR\\b|Korea|Seoul|\\bSEL\\b|\\bICN\\b',
  },
  {
    name: '新加坡',
    icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/singapore.png',
    pattern: '新加坡|🇸🇬|\\bSG\\b|Singapore|\\bSGP\\b|\\bSIN\\b|\\bXSP\\b',
  },
  {
    name: '美国',
    icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/US(2).png',
    // 移除过于宽泛的 \bNA\b，避免误匹配 Argentina NA / Canada NA 等节点
    pattern: '美国|美國|🇺🇸|\\bUS\\b|\\bUSA\\b|United\\s?States|America|\\bSJC\\b|\\bJFK\\b|\\bLAX\\b|\\bORD\\b|\\bATL\\b|\\bDFW\\b|\\bSFO\\b|\\bMIA\\b|\\bSEA\\b|\\bIAD\\b',
  },
  {
    name: '欧洲',
    icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/01Country/EuropeanUnion(2).png',
    pattern: '奥地利|奥地利共和国|比利时|保加利亚|克罗地亚|塞浦路斯|捷克|丹麦|爱沙尼亚|芬兰|法国|德国|希腊|匈牙利|爱尔兰|意大利|拉脱维亚|立陶宛|卢森堡|荷兰|波兰|葡萄牙|罗马尼亚|斯洛伐克|斯洛文尼亚|西班牙|瑞典|英国|瑞士|挪威|冰岛|乌克兰|摩尔多瓦|塞尔维亚|London|United\\s?Kingdom|England|Germany|France|Netherlands|Amsterdam|Frankfurt|Paris|Switzerland|Zurich|Norway|Oslo|Iceland|Ukraine|\\bLON\\b|\\bUK\\b|\\bGB\\b|\\bGBR\\b|\\bCH\\b|\\bNO\\b|\\bIS\\b|\\bUA\\b|🇧🇪|🇨🇿|🇩🇰|🇫🇮|🇫🇷|🇩🇪|🇮🇪|🇮🇹|🇱🇹|🇱🇺|🇳🇱|🇵🇱|🇸🇪|🇬🇧|🇨🇭|🇳🇴|🇮🇸|🇺🇦|\\bCDG\\b|\\bFRA\\b|\\bAMS\\b|\\bMAD\\b|\\bBCN\\b|\\bFCO\\b|\\bMUC\\b|\\bBRU\\b|\\bLHR\\b|\\bLGW\\b',
  },
];

// ==================== 辅助函数 ====================
function extractDnsHost(rawNameserver) {
  const withoutFragment = rawNameserver.trim().toLowerCase().split('#', 1)[0];
  if (!withoutFragment) return '';
  const withoutScheme = withoutFragment.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  const authority = withoutScheme.split(/[/?]/, 1)[0];
  if (!authority) return '';
  // 正确提取 IPv6 字面量，如 [2606:4700:4700::1111]:443 -> 2606:4700:4700::1111
  if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']');
    return closeIdx > 1 ? authority.slice(1, closeIdx) : authority.slice(1);
  }
  return authority.split(':', 1)[0];
}

function stripDnsFragment(rawNameserver) {
  return rawNameserver.trim().split('#', 1)[0].trim();
}

function isPublicNameserver(rawNameserver) {
  const normalized = rawNameserver.trim().toLowerCase();
  if (!normalized || normalized === 'system' || normalized.startsWith('system://')) {
    return true;
  }
  const host = extractDnsHost(normalized);
  if (!host) return true;

  const publicHosts = new Set([
    '223.5.5.5', '223.6.6.6', '2400:3200::1', '2400:3200:baba::1',
    '119.29.29.29', '1.12.12.12', '120.53.53.53', '2402:4e00::',
    '114.114.114.114', '114.114.115.115', '180.76.76.76', '117.50.10.10',
    '1.1.1.1', '1.0.0.1', '1.1.1.2', '1.0.0.2', '2606:4700:4700::1111', '2606:4700:4700::1001',
    '8.8.8.8', '8.8.4.4', '2001:4860:4860::8888', '2001:4860:4860::8844',
    '9.9.9.9', '9.9.9.10', '149.112.112.112', '2620:fe::fe',
    '208.67.222.222', '208.67.220.220',
    '127.0.0.1', '::1', 'localhost',
  ]);
  if (publicHosts.has(host)) return true;

  const publicDomainSuffixes = [
    'alidns.com', 'doh.pub', 'dot.pub', 'dnspod.cn', 'dns.google',
    'cloudflare-dns.com', 'one.one.one.one', 'quad9.net', 'opendns.com',
    'nextdns.io', 'adguard-dns.com', 'adguard.com', 'dns.sb',
    'controld.com', 'mullvad.net',
  ];
  return publicDomainSuffixes.some(suffix => host === suffix || host.endsWith(`.${suffix}`));
}

function collectPrivateNameservers(dnsConfig = {}) {
  const safeDns = dnsConfig && typeof dnsConfig === 'object' ? dnsConfig : {};
  const candidates = [
    ...(Array.isArray(safeDns['nameserver']) ? safeDns['nameserver'] : []),
    ...(Array.isArray(safeDns['proxy-server-nameserver']) ? safeDns['proxy-server-nameserver'] : []),
  ];
  return [...new Set(
    candidates
      .filter(ns => typeof ns === 'string')
      .map(stripDnsFragment) // 去除原配置可能携带的 #旧代理组 后缀，防止死循环或引用失效
      .filter(Boolean)
      .filter(ns => !isPublicNameserver(ns))
  )];
}

function collectProxyServerDomains(proxies = []) {
  return new Set(
    (Array.isArray(proxies) ? proxies : [])
      .map(proxy => proxy && proxy.server)
      .filter(server => typeof server === 'string')
      .map(server => server.trim().toLowerCase())
      .filter(Boolean)
  );
}

function hostPatternMatchesDomains(pattern, domains, preserveUnknown = false) {
  if (typeof pattern !== 'string') return false;
  return pattern.split(',').some(rawPattern => {
    const candidate = rawPattern.trim().toLowerCase();
    if (!candidate || candidate.startsWith('rule-set:') || candidate.startsWith('geosite:')) {
      return false;
    }
    if (preserveUnknown) return true;
    const suffix = candidate.startsWith('+.') || candidate.startsWith('*.')
      ? candidate.slice(2)
      : candidate.startsWith('.') ? candidate.slice(1) : null;
    return suffix
      ? [...domains].some(domain => domain === suffix || domain.endsWith(`.${suffix}`))
      : domains.has(candidate);
  });
}

function sanitizeDirectResolverValue(value) {
  if (typeof value === 'string') {
    const cleaned = stripDnsFragment(value);
    return cleaned || null;
  }
  if (Array.isArray(value)) {
    const cleaned = value
      .filter(item => typeof item === 'string')
      .map(stripDnsFragment)
      .filter(Boolean);
    return cleaned.length > 0 ? [...new Set(cleaned)] : null;
  }
  return null;
}

function collectProxyDomainMappings(sources, domains, preserveUnknown = false, sanitizeResolver = false) {
  const mappings = {};
  for (const source of sources) {
    if (!source || typeof source !== 'object' || Array.isArray(source)) {
      continue;
    }
    for (const [pattern, value] of Object.entries(source)) {
      if (!hostPatternMatchesDomains(pattern, domains, preserveUnknown)) {
        continue;
      }
      if (sanitizeResolver) {
        const sanitized = sanitizeDirectResolverValue(value);
        if (sanitized) mappings[pattern] = sanitized;
      } else {
        mappings[pattern] = value;
      }
    }
  }
  return mappings;
}

function isWeakSecret(secret) {
  const normalized = secret.trim();
  return !normalized || normalized === '123456' || normalized === 'password' || normalized === 'admin';
}

// ==================== 主入口 ====================
function main(config) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    config = {};
  }

  const originalDnsConfig = config['dns'] && typeof config['dns'] === 'object' && !Array.isArray(config['dns'])
    ? config['dns']
    : {};
  const providers = Object.values(config['proxy-providers'] || {})
    .filter(provider => provider && typeof provider === 'object' && !Array.isArray(provider));
  const proxyServerDomains = collectProxyServerDomains([
    ...(Array.isArray(config['proxies']) ? config['proxies'] : []),
    ...providers.flatMap(provider => Array.isArray(provider.payload) ? provider.payload : []),
  ]);

  // 仅在用户显式允许时透传未知域名映射，避免原订阅中的失效策略或 hosts 污染新配置
  const preserveUnknown = USER_OPTIONS.preserveUnknownMappings
    && providers.some(provider => provider.type === 'http' || provider.type === 'file');

  const privateNameservers = collectPrivateNameservers(originalDnsConfig);
  const proxyServerPolicy = collectProxyDomainMappings([
    originalDnsConfig['nameserver-policy'],
    originalDnsConfig['proxy-server-nameserver-policy'],
  ], proxyServerDomains, preserveUnknown, true);
  const proxyServerHosts = collectProxyDomainMappings([config['hosts']], proxyServerDomains, preserveUnknown, false);

  // ==================== 1. 基础配置 ====================
  const keepBase = USER_OPTIONS.preserveBaseNetworkSettings;
  if (!keepBase || typeof config['mixed-port'] !== 'number') {
    config['mixed-port'] = 7893;
  }
  config['mode'] = 'rule';
  config['find-process-mode'] = 'strict';
  if (!keepBase || typeof config['allow-lan'] !== 'boolean') {
    config['allow-lan'] = false;
  }
  if (!keepBase || typeof config['bind-address'] !== 'string' || !config['bind-address'].trim()) {
    config['bind-address'] = '127.0.0.1';
  }
  config['tcp-concurrent'] = true;
  config['unified-delay'] = true;
  config['keep-alive-idle'] = 600;
  config['keep-alive-interval'] = 60;
  if (!keepBase || typeof config['log-level'] !== 'string' || !config['log-level'].trim()) {
    config['log-level'] = 'info';
  }
  config['ipv6'] = USER_OPTIONS.enableIpv6;
  config['profile'] = {
    'store-selected': true,
    'store-fake-ip': true,
  };
  config['ntp'] = {
    enable: true,
    'write-to-system': false,
    server: 'time.apple.com',
    port: 123,
    interval: 30,
    'dialer-proxy': 'DIRECT',
  };
  if (!keepBase || typeof config['external-controller'] !== 'string') {
    config['external-controller'] = '127.0.0.1:9090';
  }
  config['external-ui'] = 'ui';
  // 如需固定版本与降低供应链风险，可将 URL 替换为具体 release tag
  config['external-ui-url'] = 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist-no-fonts.zip';

  if (USER_OPTIONS.controllerSecret && USER_OPTIONS.controllerSecret.trim()) {
    config['secret'] = USER_OPTIONS.controllerSecret.trim();
  } else if (typeof config['secret'] !== 'string' || isWeakSecret(config['secret'])) {
    // 移除原脚本的硬编码弱口令 '123456'；建议在 USER_OPTIONS.controllerSecret 或原配置中设置强密钥
    config['secret'] = '';
  }

  delete config['global-client-fingerprint'];

  // ==================== 2. TUN 配置 ====================
  // 默认使用 gvisor 用户态协议栈，TCP/UDP 统一处理，避免部分平台 mixed 下出现分裂绕过。
  config['tun'] = {
    enable: true,
    stack: USER_OPTIONS.tunStack,
    'dns-hijack': ['any:53', 'tcp://any:53'],
    'auto-detect-interface': true,
    'auto-route': true,
    'strict-route': USER_OPTIONS.strictRoute,
    'endpoint-independent-nat': true,
    ...(typeof USER_OPTIONS.tunMtu === 'number' && USER_OPTIONS.tunMtu > 0 ? { mtu: USER_OPTIONS.tunMtu } : {}),
    ...(USER_OPTIONS.excludeLanRoutes ? {
      'route-exclude-address': [
        '192.168.0.0/16',
        '10.0.0.0/8',
        '172.16.0.0/12',
        'fc00::/7',
        'fe80::/10',
      ],
    } : {}),
  };

  // ==================== 3. 嗅探配置 ====================
  config['sniffer'] = {
    enable: true,
    'override-destination': false,
    'parse-pure-ip': true,
    'force-dns-mapping': true,
    sniff: {
      HTTP: { ports: [80, '8080-8880'], 'override-destination': true },
      TLS: { ports: [443, 8443] },
      QUIC: { ports: [443, 8443] },
    },
    'force-domain': [
      '+.netflix.com',
      '+.nflxvideo.net',
      '+.media.dssott.com',
    ],
    'skip-domain': [
      '+.apple.com',
      'Mijia Cloud',
      'dlg.io.mi.com',
      '+.oray.com',
      '+.sunlogin.net',
      '+.rustdesk.com',
      ...USER_OPTIONS.extraSkipSniffDomains,
    ],
    'skip-dst-address': [
      '127.0.0.0/8',
      '10.0.0.0/8',
      '172.16.0.0/12',
      '192.168.0.0/16',
      '169.254.0.0/16',
      '100.64.0.0/10',
      '::1/128',
      'fc00::/7',
      'fe80::/10',
    ],
  };

  // 先展开原配置透传的 hosts，再覆盖脚本与用户显式指定的映射，防止被外部覆盖
  config['hosts'] = {
    ...proxyServerHosts,
    'services.googleapis.cn': ['services.googleapis.com'],
    ...USER_OPTIONS.localHosts,
  };

  // ==================== 4. Apple Intelligence / Siri 规则（共 18 条） ====================
  // 说明：原 ls.apple.com 与下方 Apple Maps 规则冲突导致后者不可达；此处保留更精确的
  // gspe1-ssl.ls.apple.com 走 Apple Intelligence，将 ls.apple.com 留给 Apple Maps 策略组。
  const appleIntelligenceRules = [
    ['DOMAIN-SUFFIX', 'mask.icloud.com'],
    ['DOMAIN-SUFFIX', 'apps.mzstatic.com'],
    // 收紧关键词匹配，避免误伤 sirius / osiris 等无关域名
    ['DOMAIN-REGEX', '(^|[.-])siri([.-]|$)'],
    ['DOMAIN-SUFFIX', 'apple-relay.akamaized.net'],
    ['DOMAIN-SUFFIX', 'apple-relay.apple.com'],
    ['DOMAIN-SUFFIX', 'apple-relay.cloudflare.com'],
    ['DOMAIN-SUFFIX', 'apple-relay.fastly-edge.com'],
    ['DOMAIN', 'guzzoni.apple.com'],
    ['DOMAIN', 'mask-api.fe.apple-dns.net'],
    ['DOMAIN', 'mask-api.icloud.com'],
    ['DOMAIN', 'mask-t.apple-dns.net'],
    ['DOMAIN', 'mask.apple-dns.net'],
    ['DOMAIN-SUFFIX', 'smoot.apple.com'],
    ['DOMAIN-SUFFIX', 'apple-relay.mask.apple-dns.net'],
    ['DOMAIN-SUFFIX', 'cp4.cloudflare.com'],
    ['DOMAIN-SUFFIX', 'gspe1-ssl.ls.apple.com'],
    ['DOMAIN-SUFFIX', 'gateway.icloud.com'],
    ['DOMAIN-SUFFIX', 'mask-h2.icloud.com'],
  ];

  // 严格保留 DOMAIN（精确匹配）与 DOMAIN-SUFFIX（+.后缀匹配）语义
  const proxiedAppleDns = [
    'https://1.1.1.1/dns-query#Apple Intelligence',
    'https://1.0.0.1/dns-query#Apple Intelligence',
    'https://8.8.8.8/dns-query#Apple Intelligence',
    'https://8.8.4.4/dns-query#Apple Intelligence',
    'tls://8.8.8.8#Apple Intelligence',
  ];
  const appleIntelligenceDnsPolicy = Object.fromEntries(
    appleIntelligenceRules
      .filter(([type]) => type === 'DOMAIN' || type === 'DOMAIN-SUFFIX')
      .map(([type, domain]) => [type === 'DOMAIN-SUFFIX' ? `+.${domain}` : domain, proxiedAppleDns])
  );

  // ==================== 5. DNS 设置（防泄漏版） ====================
  const domesticDirectDns = ['223.5.5.5', '119.29.29.29'];
  const domesticDirectPolicyKeys = [
    'geosite:cn,private,apple@cn,microsoft@cn,category-games@cn',
    'rule-set:add_direct_domain',
    'rule-set:cn_domain',
    'rule-set:private_domain',
    'rule-set:apple_cn',
    'rule-set:microsoft_cn',
    'rule-set:games_cn_domain',
    'rule-set:douyin_domain',
    'rule-set:tencent_domain',
    'rule-set:alibaba_domain',
    'rule-set:baidu_domain',
    'rule-set:netease_domain',
    'rule-set:bilibili_domain',
    'rule-set:jd_domain',
    'rule-set:meituan_domain',
    'rule-set:kuaishou_domain',
    'rule-set:xiaohongshu_domain',
    'rule-set:pinduoduo_domain',
    'rule-set:entertainment_cn_domain',
    'rule-set:ecommerce_cn_domain',
  ];

  config['dns'] = {
    enable: true,
    'use-hosts': true,
    'use-system-hosts': true,
    'cache-algorithm': 'arc',
    listen: '127.0.0.1:7874',
    ipv6: USER_OPTIONS.enableIpv6,
    'enhanced-mode': 'fake-ip',
    'fake-ip-range': '198.18.0.1/16',
    'fake-ip-filter-mode': 'blacklist',
    'respect-rules': true,
    // respect-rules 与 prefer-h3 互斥，必须保持 false
    'prefer-h3': false,
    'fake-ip-filter': [
      'rule-set:fakeip_filter',
      'rule-set:vowifi',
      '+.jsdelivr.net',
      '+.anti-ad.net',
      '+.ts.net',
      '+.rustdesk.com',
      '+.3gppnetwork.org',
      '+.lan',
      '+.local',
      'geosite:cn',
      'rule-set:cn_domain',
      'rule-set:private_domain',
      'rule-set:add_direct_domain',
      'rule-set:apple_cn',
      'rule-set:microsoft_cn',
      'rule-set:games_cn_domain',
      'rule-set:douyin_domain',
      'rule-set:tencent_domain',
      'rule-set:alibaba_domain',
      'rule-set:baidu_domain',
      'rule-set:netease_domain',
      'rule-set:bilibili_domain',
      'rule-set:jd_domain',
      'rule-set:meituan_domain',
      'rule-set:kuaishou_domain',
      'rule-set:xiaohongshu_domain',
      'rule-set:pinduoduo_domain',
      'rule-set:entertainment_cn_domain',
      'rule-set:ecommerce_cn_domain',
      '+.qq.com',
      '+.qpic.cn',
      '+.qlogo.cn',
      '+.wechat.com',
      '+.gtimg.com',
      '+.msftconnecttest.com',
      '+.msftncsi.com',
      'localhost.ptlogin2.qq.com',
      'localhost.sec.qq.com',
      '+.in-addr.arpa',
      '+.ip6.arpa',
      'stun.*',
      '+.stun.*.*',
      '+.turn.*.*',
      '+.ntp.org',
      'time.windows.com',
      'time.apple.com',
      'time-ios.apple.com',
      'time.google.com',
      ...USER_OPTIONS.extraFakeIpFilter,
    ],

    // Bootstrap：仅用于解析自定义私有 DoH/DoT 域名及极端情况下的引导，不参与常规境外域名解析
    'default-nameserver': domesticDirectDns,

    // 节点 server 域名解析：直连国内 IP DoH（无须 bootstrap），避免「解析依赖代理、代理依赖解析」死锁
    'proxy-server-nameserver': [
      'https://223.5.5.5/dns-query',
      'https://1.12.12.12/dns-query',
      ...privateNameservers,
    ],
    ...(Object.keys(proxyServerPolicy).length > 0 && {
      'proxy-server-nameserver-policy': proxyServerPolicy,
    }),

    // 直连域名解析：国内 DNS，保证国内 CDN 调度正确
    'direct-nameserver': domesticDirectDns,
    'direct-nameserver-follow-policy': true,
    'nameserver-policy': {
      // 规则集下载源域名走国内 DNS 解析，保证直连下载拿到国内 CDN 节点，避免 TLS 失败
      '+.jsdelivr.net': domesticDirectDns,
      '+.anti-ad.net': domesticDirectDns,
      // 显式覆盖 apple@cn：Siri/Apple Intelligence 域名必须经代理出站解析
      ...appleIntelligenceDnsPolicy,
      ...Object.fromEntries(domesticDirectPolicyKeys.map(key => [key, domesticDirectDns])),
    },

    // 全局境外上游：纯 IP 形式 DoH/DoT（免去 bootstrap），经 "#一键代理" 出站
    nameserver: [
      'https://1.1.1.1/dns-query#一键代理',
      'https://1.0.0.1/dns-query#一键代理',
      'https://8.8.8.8/dns-query#一键代理',
      'https://8.8.4.4/dns-query#一键代理',
      'tls://8.8.8.8#一键代理',
    ],
  };

  // ==================== 6. 策略组 (Proxy Groups) ====================
  const commonProxies = [
    '一键代理',
    '美国自动', '香港自动', '日本自动', '新加坡自动', '台湾自动', '韩国自动', '欧洲自动',
    '香港故转', '日本故转', '新加坡故转', '美国故转', '台湾故转', '韩国故转', '欧洲故转',
    '香港手动', '日本手动', '新加坡手动', '美国手动', '台湾手动', '韩国手动', '欧洲手动',
    '全局均衡', '家宽节点', '其他自动', '油管自动', '其他手动',
  ];

  const specialProxies = [...commonProxies, 'DIRECT'];
  const directFirstProxies = ['DIRECT', ...commonProxies];
  const foreignProxies = [...commonProxies];
  // AI Services 排除所有香港分组，且排除可切回香港的「一键代理」与「全局均衡」
  const aiProxies = commonProxies.filter(
    p => !p.includes('香港') && p !== '一键代理' && p !== '全局均衡'
  );

  const homeIcon = 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/05icon/home.png';
  const homeFilter = '^(?i)(?=.*(家宽|🏠|家庭宽带|宽带|住宅|民宅|\\bResidential\\b|\\bHome\\b|\\bISP\\b|Broadband)).*$';
  // 收紧过滤词：移除「专线」「测试」「有效」「更新」「群」「http」「地址」「联系」等易误伤正常节点的词
  const excludeInfoPattern = '返利|邀请|客服|工单|官网|网站|网址|邮箱|订阅|套餐|流量|到期|过期|剩余|重置|通知|作者|频道|获取|下次|版本|官址|已用|贩卖|倒卖|说明|教程|关注|加入|建议|卡顿|提示|公告|维护|expire|traffic|reset|subscription|remaining|used|total|email|panel|channel|author';
  const excludeInfoFilter = `(?i)(?:${excludeInfoPattern})`;
  const youtubeExcludeFilter = USER_OPTIONS.excludeHysteriaForYoutube
    ? `(?i)(?:${excludeInfoPattern}|hy2|hysteria2?)`
    : excludeInfoFilter;

  const allRegionsPattern = REGION_CONFIGS.map(r => r.pattern).join('|');
  const otherRegionsFilter = `^(?i)(?!.*(DIRECT|直接连接|${allRegionsPattern})).*$`;

  config['proxy-groups'] = [
    {
      name: '一键代理',
      type: 'select',
      proxies: commonProxies.filter(p => p !== '一键代理'),
      icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Rocket.png',
    },
    { name: 'Streaming', type: 'select', proxies: commonProxies, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/YouTube.png' },
    { name: 'GitHub', type: 'select', proxies: commonProxies, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/04ProxySoft/github(1).png' },
    { name: 'AI Services', type: 'select', proxies: aiProxies, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/AI.png' },
    // Muse 全部域名必须同一出口：主站/鉴权/虚拟机分走不同组会因出口 IP 不一致连不上。
    // 默认「其他自动」（自建洛杉矶节点所在组），可在客户端改选美国节点。
    { name: 'Muse', type: 'select', proxies: ['其他自动', ...aiProxies.filter(p => p !== '其他自动')], icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/AI.png' },
    { name: 'Google', type: 'select', proxies: commonProxies, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Google_Search.png' },
    { name: 'Emby', type: 'select', proxies: specialProxies, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Emby.png' },
    { name: 'Apple Intelligence', type: 'select', proxies: foreignProxies, icon: 'https://raw.githubusercontent.com/Seven1echo/Yaml/main/icons/Apple.png' },
    { name: 'Apple Maps', type: 'select', proxies: directFirstProxies, icon: 'https://raw.githubusercontent.com/Seven1echo/Yaml/main/icons/Apple.png' },
    { name: 'Apple', type: 'select', proxies: directFirstProxies, icon: 'https://raw.githubusercontent.com/Seven1echo/Yaml/main/icons/Apple.png' },
    { name: 'Telegram', type: 'select', proxies: commonProxies, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Telegram.png' },
    { name: 'WhatsApp', type: 'select', proxies: commonProxies, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/04ProxySoft/whatsapp.png' },
    { name: 'Facebook', type: 'select', proxies: commonProxies, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Facebook.png' },
    { name: 'Instagram', type: 'select', proxies: commonProxies, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Instagram.png' },
    { name: 'Twitter', type: 'select', proxies: commonProxies, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Twitter.png' },
    { name: 'TikTok', type: 'select', proxies: commonProxies, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/TikTok.png' },
    { name: 'Microsoft', type: 'select', proxies: directFirstProxies, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Microsoft.png' },
    { name: 'PayPal', type: 'select', proxies: specialProxies, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/04ProxySoft/paypal(2).png' },
    { name: 'Crypto', type: 'select', proxies: specialProxies, icon: 'https://raw.githubusercontent.com/lige47/QuanX-icon-rule/main/icon/04ProxySoft/Bitcoin.png' },
    { name: 'Games', type: 'select', proxies: specialProxies, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Game.png' },
    // 若订阅无欧洲节点，请在客户端手动切至「美国手动」或「其他手动」
    { name: 'VoWiFi', type: 'select', proxies: ['欧洲手动', '美国手动', '其他手动'], icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/WiFi.png' },
    { name: '兜底流量', type: 'select', proxies: commonProxies, icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Final.png' },

    {
      name: '全局均衡',
      type: 'load-balance',
      strategy: 'sticky-sessions',
      url: 'https://www.gstatic.com/generate_204',
      interval: 300,
      lazy: true,
      timeout: 2000,
      'max-failed-times': 3,
      hidden: true,
      'include-all': true,
      'exclude-filter': excludeInfoFilter,
    },
    {
      name: '家宽节点',
      type: 'select',
      'include-all': true,
      'exclude-filter': excludeInfoFilter,
      filter: homeFilter,
      icon: homeIcon,
    },
    ...REGION_CONFIGS.flatMap(({ name: region, icon, pattern }) => {
      const regionFilter = `^(?i)(?=.*(${pattern})).*$`;
      return [
        {
          name: `${region}故转`,
          type: 'fallback',
          url: 'https://www.gstatic.com/generate_204',
          // 定期探测恢复（原 interval: 0 会导致故障切换后永久停留在备组）
          interval: 300,
          lazy: true,
          timeout: 2000,
          'max-failed-times': 2,
          proxies: [`${region}手动`, `${region}自动`],
          icon,
          hidden: true,
        },
        {
          name: `${region}手动`,
          type: 'select',
          'include-all': true,
          'exclude-filter': excludeInfoFilter,
          filter: regionFilter,
          icon,
        },
        {
          name: `${region}自动`,
          type: 'url-test',
          url: 'https://www.gstatic.com/generate_204',
          interval: 300,
          lazy: true,
          tolerance: 50,
          timeout: 2000,
          'max-failed-times': 2,
          'include-all': true,
          'exclude-filter': excludeInfoFilter,
          filter: regionFilter,
          icon,
          hidden: true,
        },
      ];
    }),
    {
      name: '其他自动',
      type: 'url-test',
      url: 'https://www.gstatic.com/generate_204',
      interval: 300,
      lazy: true,
      tolerance: 50,
      timeout: 2000,
      'max-failed-times': 2,
      'include-all': true,
      'exclude-filter': excludeInfoFilter,
      filter: otherRegionsFilter,
      icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Global.png',
    },
    {
      // 油管只选自建洛杉矶节点（YunYoo/Zgo 的 Reality/AnyTLS，Hy2 已排除）：
      // 全地区参与时 url-test 只测延迟，会选低延迟但吞吐不稳的香港等机场节点，
      // 晚高峰看视频偶尔卡顿；自建 CMIN2 节点延迟高但带宽稳。
      // tolerance 50→100 减少测速抖动引起的频繁切换（切换瞬间视频必卡）。
      name: '油管自动',
      type: 'url-test',
      url: 'https://www.youtube.com/generate_204',
      interval: 180,
      lazy: false,
      tolerance: 100,
      timeout: 3000,
      'max-failed-times': 3,
      'include-all': true,
      filter: '^(?i)(?=.*(YunYoo|Zgo)).*$',
      'exclude-filter': youtubeExcludeFilter,
      icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/YouTube.png',
    },
    {
      // 兜底：自建节点全挂/改名导致油管自动空组时，自动切美国自动，不至于油管断流
      name: '油管',
      type: 'fallback',
      url: 'https://www.youtube.com/generate_204',
      interval: 180,
      lazy: false,
      timeout: 3000,
      'max-failed-times': 3,
      proxies: ['油管自动', '美国自动', '其他自动'],
      icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/YouTube.png',
    },
    {
      name: '其他手动',
      type: 'select',
      'include-all': true,
      'exclude-filter': excludeInfoFilter,
      filter: otherRegionsFilter,
      icon: 'https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Global.png',
    },
  ];

  for (const group of config['proxy-groups']) {
    if (group.type === 'select' && Array.isArray(group.proxies) && group.proxies.length > 0) {
      group['default-selected'] = group.proxies[0];
    }
    if (group['include-all']) {
      group['exclude-type'] = 'direct';
    }
    if (group.type === 'fallback' || group.type === 'url-test' || group.type === 'load-balance') {
      group['empty-fallback'] = 'REJECT';
      group['expected-status'] = 204;
    } else if (group.type === 'select' && group['include-all']) {
      group['empty-fallback'] = 'REJECT';
    }
  }

  // ==================== 7. 规则集 (Rule Providers) ====================
  config['rule-providers'] = {
    fakeip_filter: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://github.com/DustinWin/ruleset_geodata/releases/download/mihomo-ruleset/fakeip-filter.mrs' },
    ads_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://anti-ad.net/mihomo.mrs' },
    private_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs' },
    speedtest_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/ookla-speedtest.mrs' },
    ai: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs' },
    github_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/github.mrs' },
    youtube_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/youtube.mrs' },
    instagram_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/Chunlion/Clash_Rule-Set@main/rules/instagram_domain.mrs' },
    twitch_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/Chunlion/Clash_Rule-Set@main/rules/twitch_domain.mrs' },
    twitch_ip: { type: 'http', behavior: 'ipcidr', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/Chunlion/Clash_Rule-Set@main/rules/twitch_ip.mrs' },
    google_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google.mrs' },
    telegram_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/telegram.mrs' },
    line_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/Chunlion/Clash_Rule-Set@main/rules/line_domain.mrs' },
    line_ip: { type: 'http', behavior: 'ipcidr', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/Chunlion/Clash_Rule-Set@main/rules/line_ip.mrs' },
    whatsapp_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/Chunlion/Clash_Rule-Set@main/rules/whatsapp_domain.mrs' },
    whatsapp_ip: { type: 'http', behavior: 'ipcidr', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/Chunlion/Clash_Rule-Set@main/rules/whatsapp_ip.mrs' },
    douyin_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/douyin.mrs' },
    tencent_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/tencent.mrs' },
    alibaba_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/alibaba.mrs' },
    baidu_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/baidu.mrs' },
    netease_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/netease.mrs' },
    bilibili_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/bilibili.mrs' },
    jd_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/jd.mrs' },
    meituan_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/meituan.mrs' },
    kuaishou_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/kuaishou.mrs' },
    xiaohongshu_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/xiaohongshu.mrs' },
    pinduoduo_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/pinduoduo.mrs' },
    entertainment_cn_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-entertainment@cn.mrs' },
    ecommerce_cn_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ecommerce@cn.mrs' },
    tiktok_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/tiktok.mrs' },
    twitter_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/twitter.mrs' },
    netflix_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/netflix.mrs' },
    disney_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/disney.mrs' },
    spotify_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/spotify.mrs' },
    crypto_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-cryptocurrency.mrs' },
    paypal_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/paypal.mrs' },
    finance_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-finance.mrs' },
    games_cn_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-games@cn.mrs' },
    games_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-games.mrs' },
    microsoft_cn: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/microsoft@cn.mrs' },
    apple_cn: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/apple@cn.mrs' },
    onedrive_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/onedrive.mrs' },
    microsoft_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/microsoft.mrs' },
    appletv_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/apple-tvplus.mrs' },
    emby_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/666OS/rules@release/mihomo/domain/Emby.mrs' },
    add_emby: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/Chunlion/Clash-Icons@main/Emby.mrs' },
    vowifi: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/Chunlion/Clash_Rule-Set@main/rules/UK-wifi-call.mrs' },
    vowifi_ip: { type: 'http', behavior: 'ipcidr', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/Chunlion/Clash_Rule-Set@main/rules/UK-wifi-call-ip.mrs' },
    apple_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/apple.mrs' },
    'geolocation-!cn': { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/geolocation-!cn.mrs' },
    cn_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs' },
    add_direct_domain: { type: 'http', behavior: 'domain', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/Seven1echo/Yaml@main/rules/Seven1_Direct_Domain.mrs' },
    private_ip: { type: 'http', behavior: 'ipcidr', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/private.mrs' },
    google_ip: { type: 'http', behavior: 'ipcidr', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/google.mrs' },
    emby_ip: { type: 'http', behavior: 'ipcidr', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/666OS/rules@release/mihomo/ip/Emby.mrs' },
    telegram_ip: { type: 'http', behavior: 'ipcidr', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.mrs' },
    twitter_ip: { type: 'http', behavior: 'ipcidr', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/twitter.mrs' },
    netflix_ip: { type: 'http', behavior: 'ipcidr', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/netflix.mrs' },
    cn_ip: { type: 'http', behavior: 'ipcidr', format: 'mrs', interval: 86400, url: 'https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs' },
  };

  // 全部规则集直连拉取：下载源统一走 fastly.jsdelivr.net 镜像（cdn.jsdelivr.net
  // 国内直连 DNS 污染/TLS 重置，cn_ip/private_domain 曾因此下载失败）；
  // raw.githubusercontent.com 同步改写为 jsdelivr 形式，避免直连 GitHub 失败。
  // 仅 fakeip_filter 位于 github.com Release，国内直连受阻，保持经「一键代理」拉取。
  for (const [name, provider] of Object.entries(config['rule-providers'])) {
    if (provider.type === 'http') {
      provider['size-limit'] = 8 * 1024 * 1024;
      provider.proxy = name === 'fakeip_filter' ? '一键代理' : 'DIRECT';
    }
  }

  // ==================== 8. 规则匹配 (Rules) ====================
  config['rules'] = [
    // 用户自定义置顶规则（个人域名、局域网特定映射等）
    ...USER_OPTIONS.customTopRules,

    // 私有地址与局域网直连
    'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
    'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
    'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
    'IP-CIDR6,fc00::/7,DIRECT,no-resolve',
    'IP-CIDR6,fe80::/10,DIRECT,no-resolve',
    'RULE-SET,private_domain,DIRECT',
    'RULE-SET,private_ip,DIRECT,no-resolve',
    'GEOIP,private,DIRECT,no-resolve',

    // 规则集下载源直连（与 provider.proxy=DIRECT 一致，防止被后续规则抢走代理）
    'DOMAIN-SUFFIX,jsdelivr.net,DIRECT',
    'DOMAIN-SUFFIX,anti-ad.net,DIRECT',

    // RustDesk 官方域名直连；无限定端口范围默认关闭，避免误放行其他境外流量
    'DOMAIN-SUFFIX,rustdesk.com,DIRECT',
    ...(USER_OPTIONS.enableRustdeskPorts ? ['DST-PORT,21115-21119,DIRECT'] : []),

    // 广告拦截前置（避免被腾讯/国内直连规则绕过）
    'RULE-SET,ads_domain,REJECT',

    // Muse 全域名置顶（须在 WhatsApp/Facebook 规则集、cn 直连总闸、UDP443 REJECT 之前）：
    // graph.facebook.com 等鉴权域会被 whatsapp_domain 抢走、metaaivm.com 会掉进兜底，
    // 与 muse.ai 出口不一致会导致 App 连不上。域名清单据社区 Muse 规则集（32 条）。
    'DOMAIN-SUFFIX,muse.ai,Muse',
    'DOMAIN-SUFFIX,metaaivm.com,Muse',
    'DOMAIN-SUFFIX,metaaiusercontent.com,Muse',
    'DOMAIN-SUFFIX,meta.ai,Muse',
    'DOMAIN-SUFFIX,museai.com,Muse',
    'DOMAIN-SUFFIX,ecto1.ai,Muse',
    'DOMAIN-SUFFIX,ecto1usercontent.com,Muse',
    'DOMAIN-SUFFIX,meta-agents-apps.workers.dev,Muse',
    'DOMAIN,meta-ohttp-config-prod.fastly-edge.com,Muse',
    'DOMAIN,meta-ohttp-relay-prod.fastly-edge.com,Muse',
    'DOMAIN,imagine.meta.com,Muse',
    'DOMAIN-SUFFIX,hatch.club,Muse',
    'DOMAIN,node.hatch.one,Muse',
    'DOMAIN,genai-hatch-realtime.facebook.com,Muse',
    'DOMAIN,meta-ai-realtime.facebook.com,Muse',
    'DOMAIN,shortwave.facebook.com,Muse',
    'DOMAIN,ar-genai.graph.meta.com,Muse',
    'DOMAIN-SUFFIX,ai.meta.com,Muse',
    'DOMAIN-SUFFIX,aidemos.meta.com,Muse',
    'DOMAIN,auth.meta.com,Muse',
    'DOMAIN,accountscenter.meta.com,Muse',
    'DOMAIN,meta.graph.meta.com,Muse',
    'DOMAIN,ar.graph.meta.com,Muse',
    'DOMAIN,graph.facebook.com,Muse',
    'DOMAIN,b-graph.facebook.com,Muse',
    'DOMAIN,www.facebook.com,Muse',
    'DOMAIN,ep7.facebook.com,Muse',
    'DOMAIN-KEYWORD,muse-spark,Muse',

    // 检测站显式置顶于 cn_domain 之前，避免规则集缓存异常导致误直连
    'DOMAIN-SUFFIX,browserleaks.com,一键代理',

    // DoT（TCP 853）：防止硬编码 DoT 的应用直连境外暴露 DNS 查询
    'AND,((NETWORK,TCP),(DST-PORT,853)),一键代理',

    // 微信/腾讯域名置顶于 UDP443 REJECT 之前，保障朋友圈视频等直连体验
    'RULE-SET,tencent_domain,DIRECT',
    'DOMAIN-SUFFIX,qq.com,DIRECT',
    'DOMAIN-SUFFIX,qpic.cn,DIRECT',
    'DOMAIN-SUFFIX,qlogo.cn,DIRECT',
    'DOMAIN-SUFFIX,wechat.com,DIRECT',
    'DOMAIN-SUFFIX,gtimg.com,DIRECT',
    'DOMAIN-SUFFIX,tencent.com,DIRECT',

    // YouTube QUIC 拒绝、强制回落 TCP：油管节点是 Reality/AnyTLS（TCP 隧道），
    // QUIC 的 UDP 包被封装进 TCP 后队头阻塞+丢包重传，表现为偶尔卡顿；
    // 走 TCP 的 HTTP/2 实测更稳（此前已验证油管走 Reality 快于 Hy2/QUIC）。
    'AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,youtube_domain)),REJECT',

    // STUN 拦截（防 WebRTC 泄漏）
    ...(USER_OPTIONS.blockStun ? [
      'AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT',
      'AND,((NETWORK,UDP),(DST-PORT,19302)),REJECT',
    ] : []),

    // 可选：国内大厂/三大运营商 ASN 直连兜底（置于广告与 STUN 拦截之后）
    ...(USER_OPTIONS.enableCnAsnDirect ? [
      'IP-ASN,132203,DIRECT,no-resolve',
      'IP-ASN,139341,DIRECT,no-resolve',
      'IP-ASN,45090,DIRECT,no-resolve',
      'IP-ASN,37963,DIRECT,no-resolve',
      'IP-ASN,45102,DIRECT,no-resolve',
      'IP-ASN,24429,DIRECT,no-resolve',
      'IP-ASN,38365,DIRECT,no-resolve',
      'IP-ASN,55967,DIRECT,no-resolve',
      'IP-ASN,45062,DIRECT,no-resolve',
      'IP-ASN,131486,DIRECT,no-resolve',
      'IP-ASN,133865,DIRECT,no-resolve',
      'IP-ASN,4134,DIRECT,no-resolve',
      'IP-ASN,4837,DIRECT,no-resolve',
      'IP-ASN,9808,DIRECT,no-resolve',
    ] : []),

    // 拦截非国内/非私有域名的 UDP 443（QUIC），仅使用域名规则集合以避免额外触发 DNS 解析
    'AND,((NETWORK,UDP),(DST-PORT,443),(NOT,((OR,((RULE-SET,cn_domain),(RULE-SET,private_domain)))))),REJECT',

    // VoWiFi（UDP 500/4500 默认不全局劫持，以免影响普通 IPSec/IKEv2 VPN）
    'DOMAIN-SUFFIX,3gppnetwork.org,VoWiFi',
    ...(USER_OPTIONS.hijackIpsecForVoWiFi ? [
      'AND,((NETWORK,UDP),(DST-PORT,500)),VoWiFi',
      'AND,((NETWORK,UDP),(DST-PORT,4500)),VoWiFi',
    ] : []),
    'RULE-SET,vowifi,VoWiFi',
    'RULE-SET,vowifi_ip,VoWiFi,no-resolve',

    'RULE-SET,microsoft_cn,DIRECT',

    // Apple Intelligence / Siri（须置于 apple_cn DIRECT 之前）
    ...appleIntelligenceRules.map(([type, domain]) => `${type},${domain},Apple Intelligence`),

    // Apple Maps（默认直连，如需境外地图数据可在客户端切至「一键代理」）
    'DOMAIN-SUFFIX,ls.apple.com,Apple Maps',
    'DOMAIN-SUFFIX,ls-apple.com,Apple Maps',
    'DOMAIN-SUFFIX,maps.apple.com,Apple Maps',
    'DOMAIN-SUFFIX,apple-mapkit.com,Apple Maps',
    'RULE-SET,apple_cn,DIRECT',
    'RULE-SET,speedtest_domain,DIRECT',

    // 阿里系海外站点须在 cn_domain / alibaba_domain 直连之前放行代理
    'DOMAIN-SUFFIX,aliexpress.com,一键代理',
    'DOMAIN-SUFFIX,aliexpress.ru,一键代理',
    'DOMAIN-SUFFIX,lazada.com,一键代理',

    // 国内直连总闸
    'RULE-SET,cn_domain,DIRECT',
    'RULE-SET,add_direct_domain,DIRECT',
    'RULE-SET,alibaba_domain,DIRECT',
    'RULE-SET,baidu_domain,DIRECT',
    'RULE-SET,netease_domain,DIRECT',
    'RULE-SET,bilibili_domain,DIRECT',
    'RULE-SET,jd_domain,DIRECT',
    'RULE-SET,meituan_domain,DIRECT',
    'RULE-SET,kuaishou_domain,DIRECT',
    'RULE-SET,xiaohongshu_domain,DIRECT',
    'RULE-SET,pinduoduo_domain,DIRECT',
    'RULE-SET,entertainment_cn_domain,DIRECT',
    'RULE-SET,ecommerce_cn_domain,DIRECT',
    'RULE-SET,douyin_domain,DIRECT',
    'RULE-SET,games_cn_domain,DIRECT',
    'RULE-SET,cn_ip,DIRECT,no-resolve',
    'GEOIP,CN,DIRECT,no-resolve',

    // AI / 开发 / 影音 / 社交（Muse 域名已在上方置顶走 Muse 组）
    'RULE-SET,ai,AI Services',
    'RULE-SET,github_domain,GitHub',
    'DOMAIN-SUFFIX,googlevideo.com,油管',
    'DOMAIN-SUFFIX,youtube.com,油管',
    'DOMAIN-SUFFIX,ytimg.com,油管',
    'RULE-SET,youtube_domain,油管',
    'RULE-SET,twitch_domain,Streaming',
    'RULE-SET,twitch_ip,Streaming,no-resolve',
    'RULE-SET,google_domain,Google',
    'RULE-SET,games_domain,Games',
    'RULE-SET,onedrive_domain,Microsoft',
    'RULE-SET,microsoft_domain,Microsoft',
    'RULE-SET,appletv_domain,Streaming',
    'RULE-SET,emby_domain,Emby',
    'RULE-SET,apple_domain,Apple',
    'RULE-SET,telegram_domain,Telegram',
    'RULE-SET,line_domain,Telegram',
    'RULE-SET,line_ip,Telegram,no-resolve',
    'DOMAIN-SUFFIX,whatsapp.net,WhatsApp',
    'RULE-SET,whatsapp_domain,WhatsApp',
    'RULE-SET,whatsapp_ip,WhatsApp,no-resolve',
    'GEOSITE,facebook,Facebook',
    'GEOIP,facebook,Facebook,no-resolve',
    'RULE-SET,instagram_domain,Instagram',
    'RULE-SET,tiktok_domain,TikTok',
    'RULE-SET,twitter_domain,Twitter',
    'RULE-SET,netflix_domain,Streaming',
    'RULE-SET,disney_domain,Streaming',
    'RULE-SET,spotify_domain,Streaming',
    'RULE-SET,crypto_domain,Crypto',
    'RULE-SET,paypal_domain,PayPal',
    'RULE-SET,finance_domain,PayPal',
    'RULE-SET,add_emby,Emby',
    'RULE-SET,emby_ip,Emby,no-resolve',
    'RULE-SET,google_ip,Google,no-resolve',
    'RULE-SET,telegram_ip,Telegram,no-resolve',
    'RULE-SET,twitter_ip,Twitter,no-resolve',
    'RULE-SET,netflix_ip,Streaming,no-resolve',
    'RULE-SET,geolocation-!cn,一键代理',
    'MATCH,兜底流量',
  ];

  return config;
}
