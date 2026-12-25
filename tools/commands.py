#!/usr/bin/env python3
"""Which commands of FRR does this program not know?

    tools/commands.py /path/to/frr target/release/frr            # configuration
    tools/commands.py /path/to/frr target/release/frr --show     # prints `show` commands, for vtysh

FRR_TREE is a built source tree: vtysh/vtysh_cmd*.c list every command with the
sections it belongs to. For each one, the shortest form and the one with all options
are made with arbitrary values, and `frr -C` judges them. Statements that are refused
for their values do not count. Needs the rights that `frr -C` needs.
"""
import collections, glob, os, re, subprocess, sys, tempfile

if len(sys.argv) not in (3, 4):
    sys.exit(__doc__)
F, FRR, SHOW = sys.argv[1], sys.argv[2], sys.argv[3:] == ['--show']
src=open(F+'/vtysh/vtysh_cmd.c').read()
defs={}
for m in re.finditer(r'DEFSH(?:_\w+)?\s*\((.*?),\s*(\w+_cmd_vtysh),\s*((?:"(?:[^"\\]|\\.)*"\s*)+),',src,re.S):
    defs[m.group(2)]=''.join(re.findall(r'"((?:[^"\\]|\\.)*)"',m.group(3)))
nodes=collections.defaultdict(list)
for f in [F+'/vtysh/vtysh_cmd.c']+glob.glob(F+'/vtysh/vtysh_cmd.*.c'):
    n=None
    for l in open(f):
        m=re.search(r'gn_(\w+_NODE)\[',l)
        if m and l.startswith(('static','struct')): n=m.group(1)
        m=re.search(r'\(void \*\)&(\w+_cmd_vtysh)',l)
        if m and m.group(1) in defs and n and defs[m.group(1)] not in nodes[n]: nodes[n].append(defs[m.group(1)])
HEAD={'ENABLE_NODE':[],'CONFIG_NODE':[],'BABEL_NODE':['router babel'],'BFD_NODE':['bfd'],'BFD_PEER_NODE':['bfd','peer 192.0.2.9'],'BFD_PROFILE_NODE':['bfd','profile foo'],
'BGP_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2'],'BGP_EVPN_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family l2vpn evpn'],'BGP_EVPN_VNI_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family l2vpn evpn','vni 5'],
'BGP_FLOWSPECV4_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family ipv4 flowspec'],'BGP_FLOWSPECV6_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family ipv6 flowspec'],
'BGP_IPV4L_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family ipv4 labeled-unicast'],'BGP_IPV4M_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family ipv4 multicast'],'BGP_IPV4_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family ipv4 unicast'],
'BGP_IPV6L_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family ipv6 labeled-unicast'],'BGP_IPV6M_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family ipv6 multicast'],'BGP_IPV6_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family ipv6 unicast'],
'BGP_VPNV4_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family ipv4 vpn'],'BGP_VPNV6_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family ipv6 vpn'],'BGP_SRV6_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','segment-routing srv6'],'BGP_LS_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','address-family link-state link-state'],
'BMP_NODE':['router bgp 65000','@neighbor 192.0.2.9 remote-as 2','bmp targets foo'],'EIGRP_NODE':['router eigrp 5'],'INTERFACE_NODE':['interface eth0'],'ISIS_NODE':['router isis foo'],'ISIS_FLEX_ALGO_NODE':['router isis foo','flex-algo 128'],
'ISIS_SRV6_NODE':['router isis foo','segment-routing srv6'],'ISIS_SRV6_NODE_MSD_NODE':['router isis foo','segment-routing srv6','node-msd'],'KEYCHAIN_NODE':['key chain foo'],'KEYCHAIN_KEY_NODE':['key chain foo','key 1'],
'LDP_NODE':['mpls ldp'],'LDP_IPV4_NODE':['mpls ldp','address-family ipv4'],'LDP_IPV6_NODE':['mpls ldp','address-family ipv6'],'LDP_IPV4_IFACE_NODE':['mpls ldp','address-family ipv4','interface eth0'],'LDP_IPV6_IFACE_NODE':['mpls ldp','address-family ipv6','interface eth0'],
'LDP_L2VPN_NODE':['l2vpn foo type vpls'],'LDP_PSEUDOWIRE_NODE':['l2vpn foo type vpls','member pseudowire mpw0'],'LINK_PARAMS_NODE':['interface eth0','link-params'],'NH_GROUP_NODE':['nexthop-group foo'],
'OPENFABRIC_NODE':['router openfabric foo'],'OSPF_NODE':['router ospf'],'OSPF6_NODE':['router ospf6'],'PBRMAP_NODE':['pbr-map foo seq 5'],'PIM_NODE':['router pim'],'PIM6_NODE':['router pim6'],
'RIP_NODE':['router rip'],'RIPNG_NODE':['router ripng'],'RMAP_NODE':['route-map foo permit 10'],'RPKI_NODE':['rpki'],'SEGMENT_ROUTING_NODE':['segment-routing'],'SRV6_NODE':['segment-routing','srv6'],
'SRV6_LOCS_NODE':['segment-routing','srv6','locators'],'SRV6_LOC_NODE':['segment-routing','srv6','locators','locator foo'],'SRV6_ENCAP_NODE':['segment-routing','srv6','encapsulation'],'SRV6_SIDS_NODE':['segment-routing','srv6','static-sids'],
'SR_TRAFFIC_ENG_NODE':['segment-routing','traffic-eng'],'SR_SEGMENT_LIST_NODE':['segment-routing','traffic-eng','segment-list foo'],'SR_POLICY_NODE':['segment-routing','traffic-eng','policy color 1 endpoint 192.0.2.9'],
'SR_CANDIDATE_DYN_NODE':['segment-routing','traffic-eng','policy color 1 endpoint 192.0.2.9','candidate-path preference 100 name foo dynamic'],'PCEP_NODE':['segment-routing','traffic-eng','pcep'],'PCEP_PCC_NODE':['segment-routing','traffic-eng','pcep','pcc'],
'PCEP_PCE_NODE':['segment-routing','traffic-eng','pcep','pce foo'],'PCEP_PCE_CONFIG_NODE':['segment-routing','traffic-eng','pcep','pce-config foo'],'VRF_NODE':['vrf RED'],'VTY_NODE':['line vty']}
# One instance of a syntax: the first way through it, and one that uses every option.
def tokens(s): return re.findall(r'\$\w+|\.\.\.|[\[\]<>|{}!]|\([^)]*\)|[^\s\[\]<>|{}$!(]+',re.sub(r'<((?:\([^)]*\))\$?)',r'<\1',s))
VAL={'A.B.C.D':'192.0.2.9','A.B.C.D/M':'10.0.0.0/8','X:X::X:X':'2001:db8::9','X:X::X:X/M':'2001:db8::/32','X:X:X:X:X:X':'02:00:00:00:00:01','X:X:X:X:X:X/M':'02:00:00:00:00:01/48','M:A:C':'02:00:00:00:00:01','ASNUM':'65001','HH:MM:SS':'10:00:00','MONTH':'jan','ASN:NN_OR_IP-ADDRESS:NN':'65000:1','NAME':'foo','IFNAME':'eth0','INTERFACE':'eth0'}
def parse(t,i,every,stop):
    # alternatives separated by | until a token in stop
    alts=[[]]
    while i<len(t) and t[i] not in stop:
        x=t[i]
        if x=='|': alts.append([]); i+=1; continue
        need=i>0 and t[i-1]=='!'
        if x in '[<{':
            end={'[':']','<':'>','{':'}'}[x]
            o,i=parse(t,i+1,every,end); i+=1
            if i<len(t) and t[i].startswith('$'): i+=1
            if x=='<': alts[-1]+=o[0]
            elif x=='{':
                if every: [alts[-1].extend(a) for a in o]
                else: alts[-1]+=o[0]
            elif every or need: alts[-1]+=o[0]
            continue
        if x=='!': i+=1; continue
        if x.startswith('$') or x=='...': i+=1; continue
        m=re.match(r'\((-?\d+)-(\d+)\)',x)
        if m:
            v=str(max(int(m.group(1)),1) if int(m.group(2))>=1 else 0)
        elif x in VAL: v=VAL[x]
        elif x.upper()==x and re.search('[A-Z]',x) and x not in('E',): v='foo'
        else: v=x
        alts[-1].append(v); i+=1
    return alts,i
out=[]; seen=set()
SKIP=('show','debug','no debug','exit','end','quit','list','find','do ','write','copy','clear','terminal','help','output','autocomplete','username','configure','enable','disable','echo','who','logmsg','send','test')
for n,cs in nodes.items():
    if n not in HEAD: continue
    for c in cs:
        s=re.sub(r'^\[no(\$\w+)?\]\s*','',c)
        if SHOW != s.startswith('show') or (n=='ENABLE_NODE') != SHOW or not SHOW and (s.startswith(('no ','[no')) or s.startswith(SKIP)): continue
        for every in (False,True):
            a,_=parse(tokens(s),0,every,'')
            l=' '.join(a[0])
            if (n,l) in seen or not l: continue
            seen.add((n,l)); out.append((n,HEAD[n],l,c))
if SHOW:
    print('\n'.join(l for _,_,l,_ in out)); sys.exit()
text=[]; at={}
for i,(n,h,l,c) in enumerate(out):
    text += [x.lstrip('@') for x in h]+[l]; at[len(text)]=i; text.append('end')
# In a place of its own: some statements name files, which are created.
with tempfile.TemporaryDirectory() as d:
    with open(d+'/frr.conf','w') as f: f.write('\n'.join(text)+'\n')
    r=subprocess.run([os.path.abspath(FRR),'-C','-f',d+'/frr.conf'],capture_output=True,text=True,cwd=d,env={**os.environ,'FRR_TEST_LACKS':'nothing'})
unknown=collections.OrderedDict()
for l in (r.stdout+r.stderr).splitlines():
    m=re.match(r'.*line (\d+): (.*)',l)
    if m and int(m[1]) in at and re.search('unknown|incomplete',m[2],re.I):
        n,_,line,c=out[at[int(m[1])]]
        unknown.setdefault((n,c),line)
for (n,c),line in unknown.items(): print(f'{n[:-5]:<14} {line}')
print(f'{len(out)} statements tried, {len(unknown)} commands not known',file=sys.stderr)
