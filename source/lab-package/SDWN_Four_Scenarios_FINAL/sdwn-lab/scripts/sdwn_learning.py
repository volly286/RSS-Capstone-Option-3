"""POX OpenFlow 1.0 teaching forwarder for one shared radio port.

In a single-radio OVSAP, all stations enter on the same OpenFlow port.
OFPP_IN_PORT deliberately sends the packet back to the ingress port;
ordinary OFPP_FLOOD would exclude it. This is a teaching proof of concept,
not a production learning switch. Check connectivity before doing attacks.
"""
from pox.core import core
import pox.openflow.libopenflow_01 as of

log = core.getLogger()

def _packet_in(event):
    pkt = event.parsed
    if not pkt or not pkt.parsed:
        return
    # No rule is installed: every non-quarantined packet reaches the controller.
    # A higher-priority dl_src=... drop entry still overrides the table miss.
    msg = of.ofp_packet_out()
    msg.in_port = event.port
    msg.data = event.ofp
    msg.actions.append(of.ofp_action_output(port=of.OFPP_IN_PORT))
    event.connection.send(msg)

def _connection_up(event):
    log.info('SDWN lab switch connected: %s', event.dpid)

def launch():
    core.openflow.addListenerByName('PacketIn', _packet_in)
    core.openflow.addListenerByName('ConnectionUp', _connection_up)
    log.info('SDWN teaching forwarder loaded (single radio only)')
