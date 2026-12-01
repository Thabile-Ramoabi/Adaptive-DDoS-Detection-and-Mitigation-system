"""Isolated Mininet topology for controlled data collection."""

from mininet.topo import Topo


class ControlledLabTopology(Topo):
    """Nine-node routed lab with no connection to the host network."""

    def build(self):
        nodes = (
            "border-a",
            "border-b",
            "internal-c",
            "internal-d",
            "internal-e",
            "isp-upstream",
            "legitimate-client",
            "traffic-testing-client",
            "protected-server",
        )
        for node in nodes:
            self.addHost(node)

        self.addLink(
            "legitimate-client",
            "border-a",
            intfName1="legit-eth0",
            intfName2="border-a-eth0",
        )
        self.addLink(
            "traffic-testing-client",
            "border-b",
            intfName1="test-eth0",
            intfName2="border-b-eth0",
        )
        self.addLink("border-a", "internal-c")
        self.addLink("border-b", "internal-d")
        self.addLink("internal-c", "internal-e")
        self.addLink("internal-d", "internal-e")
        self.addLink(
            "internal-e",
            "protected-server",
            intfName2="server-eth0",
        )
        self.addLink(
            "isp-upstream",
            "border-a",
            intfName1="isp-eth0",
            intfName2="border-a-eth2",
        )
        self.addLink(
            "isp-upstream",
            "border-b",
            intfName1="isp-eth1",
            intfName2="border-b-eth2",
        )


topos = {"controlled": ControlledLabTopology}
