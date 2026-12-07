
#!/usr/bin/env bash
set -euo pipefail

# Back up existing FRR configuration
stamp=$(date +%Y%m%d-%H%M%S)
backup="/etc/frr/ddos-backup-$stamp"

mkdir -p "$backup"

for r in isp A B C D E; do
    if [ -d "/etc/frr/ddos-$r" ]; then
        cp -a "/etc/frr/ddos-$r" "$backup/$r"
    fi
done

# Create FRR configuration directories
for r in isp A B C D E; do
    install -d -m 755 "/etc/frr/ddos-$r"
done

# Zebra configuration
for r in isp A B C D E; do
    cat > "/etc/frr/ddos-$r/zebra.conf" <<EOF
hostname ddos-$r-zebra
password zebra
EOF
done

# OSPF configuration for internal network
for r in A B C D E; do

    case "$r" in
        A)
            nets='10.0.11.0/30 10.0.12.0/30 10.0.17.0/30'
            rid='1.1.1.1'
            ;;
        B)
            nets='10.0.13.0/30 10.0.14.0/30 10.0.18.0/30'
            rid='2.2.2.2'
            ;;
        C)
            nets='10.0.15.0/30 10.0.16.0/30 10.0.17.0/30 10.0.18.0/30 10.20.3.0/24'
            rid='3.3.3.3'
            ;;
        D)
            nets='10.0.11.0/30 10.0.13.0/30 10.0.15.0/30 10.20.1.0/24'
            rid='4.4.4.4'
            ;;
        E)
            nets='10.0.12.0/30 10.0.14.0/30 10.0.16.0/30 10.20.2.0/24'
            rid='5.5.5.5'
            ;;
    esac

    {
        echo "hostname ddos-$r-ospfd"
        echo 'password zebra'
        echo 'router ospf'
        echo " ospf router-id $rid"

        for n in $nets; do
            echo " network $n area 0"
        done

        # Only border routers originate defaults
        if [[ "$r" == A || "$r" == B ]]; then
            echo " default-information originate metric 10 metric-type 1"
        fi

    } > "/etc/frr/ddos-$r/ospfd.conf"

done

# ISP BGP configuration (AS 65000)
cat > /etc/frr/ddos-isp/bgpd.conf <<'EOF'
hostname ISP-BGP
password zebra

ip prefix-list RTBH-AUTHORIZED seq 10 permit 10.20.1.0/24 ge 32 le 32
ip prefix-list RTBH-AUTHORIZED seq 20 permit 10.20.2.0/24 ge 32 le 32
ip prefix-list RTBH-AUTHORIZED seq 30 permit 10.20.3.0/24 ge 32 le 32

ip prefix-list NORMAL-PREFIXES seq 10 permit 10.20.1.0/24
ip prefix-list NORMAL-PREFIXES seq 20 permit 10.20.2.0/24
ip prefix-list NORMAL-PREFIXES seq 30 permit 10.20.3.0/24

bgp community-list standard RTBH-COMMUNITY permit 65535:666

route-map ISP-INBOUND permit 10
 match ip address prefix-list RTBH-AUTHORIZED
 match community RTBH-COMMUNITY
 set ip next-hop 192.0.2.1
 set community no-export additive
exit

route-map ISP-INBOUND deny 20
 match community RTBH-COMMUNITY
exit

route-map ISP-INBOUND permit 30
 match ip address prefix-list NORMAL-PREFIXES
exit

route-map ISP-INBOUND deny 40
exit

router bgp 65000
 bgp router-id 10.0.1.1
 no bgp ebgp-requires-policy
 neighbor 10.0.1.2 remote-as 65001
 neighbor 10.0.2.2 remote-as 65001

 address-family ipv4 unicast
  neighbor 10.0.1.2 route-map ISP-INBOUND in
  neighbor 10.0.2.2 route-map ISP-INBOUND in
 exit-address-family
EOF

# Border router BGP configuration (AS 65001)
for r in A B; do

    if [ "$r" = A ]; then
        local_ip=10.0.1.2
        peer=10.0.1.1
    else
        local_ip=10.0.2.2
        peer=10.0.2.1
    fi

    cat > "/etc/frr/ddos-$r/bgpd.conf" <<EOF
hostname Router-$r-BGP
password zebra

route-map RTBH-ORIGIN permit 10
 set community 65535:666 additive
exit

router bgp 65001
 bgp router-id $local_ip
 no bgp ebgp-requires-policy
 neighbor $peer remote-as 65000

 address-family ipv4 unicast
  neighbor $peer send-community
  network 10.20.1.0/24
  network 10.20.2.0/24
  network 10.20.3.0/24
 exit-address-family
EOF

done

# Router C is internal and does not run BGP
rm -f /etc/frr/ddos-C/bgpd.conf

chmod 644 /etc/frr/ddos-{isp,A,B,C,D,E}/*.conf

echo "FRRouting configuration completed."
echo "Backup location: $backup"

