import 'server_key.dart';

/// `ostp://` share-link codec — a port of ostp-core/src/share_link.rs.
/// Keep the two (and the desktop GUI's copy) in step: same parameters, same
/// order, same encoding.
///
/// `ostp://KEY@HOST:PORT?type=uot&tls=1&sni=..&insecure=1&path=%2F..&tun=true&dns=..&owndns=true&dnsall=true&name=..&pk=..`
///
/// `pk` is the server's public key (protocol v6, base64url); a link without it
/// is a v5 profile. A malformed `pk` is an error, never a v5 profile.
class ShareLink {
  String key;
  String host;
  int port;
  String transport; // 'udp' | 'uot' | 'ws'
  bool tls;
  String? sni;
  bool insecure;
  String? path;
  bool tun;
  String? dns;
  bool owndns;
  bool dnsall;
  String? name;

  /// The server's public key (`pk`), base64url; null for a v5 link.
  String? pk;

  ShareLink({
    required this.key,
    required this.host,
    required this.port,
    this.transport = 'udp',
    this.tls = false,
    this.sni,
    this.insecure = false,
    this.path,
    this.tun = false,
    this.dns,
    this.owndns = false,
    this.dnsall = false,
    this.name,
    this.pk,
  });

  /// `host:port`, bracketing IPv6 literals.
  String get server => host.contains(':') ? '[$host]:$port' : '$host:$port';

  static const maxLength = 4096;

  static bool _truthy(String v) => const {'1', 'true', 'yes'}.contains(v.toLowerCase());

  static String _decode(String s) {
    try {
      return Uri.decodeComponent(s.replaceAll('+', ' '));
    } on ArgumentError {
      throw const FormatException('the link has broken % escapes');
    }
  }

  static String? _nonEmpty(String v) => v.isEmpty ? null : v;

  /// Throws [FormatException] with a readable message on a malformed link.
  static ShareLink parse(String input) {
    // Real links are a few hundred bytes; refuse pasted documents before any parsing.
    if (input.length > maxLength) throw const FormatException('link is too long');
    var rest = input.trim();
    if (!rest.toLowerCase().startsWith('ostp://')) {
      throw const FormatException('not an ostp:// link');
    }
    rest = rest.substring(7).split('#').first;
    final q = rest.indexOf('?');
    final authority = (q >= 0 ? rest.substring(0, q) : rest).replaceAll(RegExp(r'/+$'), '');
    final query = q >= 0 ? rest.substring(q + 1) : '';

    final at = authority.lastIndexOf('@');
    if (at < 0) throw const FormatException('link has no access key (expected KEY@HOST:PORT)');
    final key = _decode(authority.substring(0, at));
    if (key.isEmpty) throw const FormatException('link has an empty access key');
    final hostPort = authority.substring(at + 1);

    String host;
    String portStr;
    if (hostPort.startsWith('[')) {
      final end = hostPort.indexOf(']');
      if (end < 0) throw const FormatException('unterminated IPv6 address');
      host = hostPort.substring(1, end);
      final after = hostPort.substring(end + 1);
      if (!after.startsWith(':')) throw const FormatException('link has no port');
      portStr = after.substring(1);
    } else {
      final c = hostPort.lastIndexOf(':');
      if (c < 0) throw const FormatException('link has no port');
      host = hostPort.substring(0, c);
      portStr = hostPort.substring(c + 1);
    }
    if (host.isEmpty) throw const FormatException('link has no host');
    final port = int.tryParse(portStr);
    if (port == null || port < 1 || port > 65535) throw FormatException('invalid port "$portStr"');

    if (host.length > 255) throw const FormatException('link has a host name that is too long');
    final link = ShareLink(key: key, host: host, port: port);
    var forceWss = false;
    for (final pair in query.split('&').where((p) => p.isNotEmpty)) {
      final eq = pair.indexOf('=');
      final k = eq >= 0 ? pair.substring(0, eq) : pair;
      final v = _decode(eq >= 0 ? pair.substring(eq + 1) : '');
      switch (k) {
        case 'type':
          final type = v.toLowerCase();
          if (!const {'udp', 'uot', 'tcp', 'http', 'ws', 'wss'}.contains(type)) {
            throw const FormatException('Unsupported carrier in link: expected udp, uot or ws');
          }
          forceWss = type == 'wss';
          link.transport = switch (type) {
            'udp' => 'udp',
            'ws' || 'wss' => 'ws',
            _ => 'uot',
          };
          break;
        case 'tls':
          link.tls = _truthy(v);
          break;
        case 'sni':
          link.sni = _nonEmpty(v);
          break;
        case 'insecure':
          link.insecure = _truthy(v);
          break;
        case 'path':
          link.path = _nonEmpty(v);
          break;
        case 'tun':
          link.tun = _truthy(v);
          break;
        case 'dns':
          link.dns = _nonEmpty(v);
          break;
        case 'owndns':
          link.owndns = _truthy(v);
          break;
        case 'dnsall':
          link.dnsall = _truthy(v);
          break;
        case 'name':
          link.name = _nonEmpty(v);
          break;
        case 'pk':
          try {
            link.pk = checkServerKey(v);
          } on FormatException catch (e) {
            throw FormatException('the link has an invalid server key (pk): ${e.message}');
          }
          break;
      }
    }
    if (link.transport == 'ws') {
      link.tls = link.tls || forceWss;
      if (!(link.path?.startsWith('/') ?? false)) {
        throw const FormatException('WebSocket requires an absolute path');
      }
    } else if (link.tls || link.path != null) {
      link.transport = 'uot';
    }
    if ((link.name?.length ?? 0) > 64) link.name = link.name!.substring(0, 64);
    return link;
  }

  /// RFC 3986 unreserved characters stay, everything else is %-encoded
  /// (Uri.encodeComponent also leaves !'()* alone, the Rust side does not).
  static String _encode(String s) => Uri.encodeComponent(s).replaceAllMapped(
        RegExp(r"[!'()*]"),
        (m) => '%${m[0]!.codeUnitAt(0).toRadixString(16).toUpperCase()}',
      );

  String toUri() {
    final q = <String>['type=$transport'];
    if (tls) q.add('tls=1');
    if (sni != null) q.add('sni=${_encode(sni!)}');
    if (insecure) q.add('insecure=1');
    if (path != null) q.add('path=${_encode(path!)}');
    if (tun) q.add('tun=true');
    if (dns != null) q.add('dns=${_encode(dns!)}');
    if (owndns) q.add('owndns=true');
    if (dnsall) q.add('dnsall=true');
    if (name != null) q.add('name=${_encode(name!)}');
    if (pk != null) q.add('pk=$pk');
    return 'ostp://${_encode(key)}@$server?${q.join('&')}';
  }
}
