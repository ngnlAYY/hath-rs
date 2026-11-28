//! 默认网关的地址：NAT-PMP 的请求要发给它。

use std::net::Ipv4Addr;

/// 路由表里“经由网关”的标志位（RTF_GATEWAY）。
const VIA_GATEWAY: u16 = 0x2;

/// 默认网关的 IPv4 地址，取自 Linux 内核的路由表。别的系统上、或者没有默认路由时是 None。
pub(crate) fn default_gateway() -> Option<Ipv4Addr> {
    parse(&std::fs::read_to_string("/proc/net/route").ok()?)
}

/// 从 /proc/net/route 的内容里找默认路由的网关；有好几条时取跃点数最小的。
fn parse(table: &str) -> Option<Ipv4Addr> {
    table.lines().filter_map(default_route).min_by_key(|&(metric, _)| metric).map(|(_, ip)| ip)
}

/// 路由表的一行如果是经由网关的默认路由，返回它的跃点数和网关。
fn default_route(line: &str) -> Option<(u32, Ipv4Addr)> {
    // 各列依次是：接口、目的地、网关、标志、引用数、使用数、跃点数、掩码……
    let fields: Vec<&str> = line.split_whitespace().collect();
    let &[_, destination, gateway, flags, _, _, metric, mask, ..] = fields.as_slice() else {
        return None;
    };
    let flags = u16::from_str_radix(flags, 16).ok()?;
    if destination != "00000000" || mask != "00000000" || flags & VIA_GATEWAY == 0 {
        return None;
    }
    // 内核把网络字节序的地址当成本机字节序的整数打印，所以按本机字节序拆回去
    let gateway = u32::from_str_radix(gateway, 16).ok()?;
    Some((metric.parse().ok()?, Ipv4Addr::from(gateway.to_ne_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 内核打印这个地址的样子。
    fn printed(ip: [u8; 4]) -> String {
        format!("{:08X}", u32::from_ne_bytes(ip))
    }

    #[test]
    fn the_default_route_with_the_lowest_metric_wins() {
        let table = format!(
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
             wlan0\t00000000\t{}\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
             eth0\t00000000\t{}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             eth0\t{}\t00000000\t0001\t0\t0\t100\t{}\t0\t0\t0\n",
            printed([10, 0, 0, 1]),
            printed([192, 168, 1, 1]),
            printed([192, 168, 1, 0]),
            printed([255, 255, 255, 0]),
        );
        assert_eq!(parse(&table), Some(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn a_table_without_a_default_route_has_no_gateway() {
        let table = format!(
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
             eth0\t{}\t00000000\t0001\t0\t0\t100\t{}\t0\t0\t0\n",
            printed([192, 168, 1, 0]),
            printed([255, 255, 255, 0]),
        );
        assert_eq!(parse(&table), None);
        assert_eq!(parse(""), None);
    }
}
