//
// Copyright (C) 2014 OpenSim Ltd.
//
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#include "inet/routing/aodv/Aodv.h"

#include "inet/common/IProtocolRegistrationListener.h"
#include "inet/common/ModuleAccess.h"
#include "inet/common/ProtocolTag_m.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/stlutils.h"
#include "inet/linklayer/ieee802154/Ieee802154Mac.h"
#include "inet/linklayer/common/InterfaceTag_m.h"
#include "inet/networklayer/common/HopLimitTag_m.h"
#include "inet/networklayer/common/L3AddressResolver.h"
#include "inet/networklayer/common/L3AddressTag_m.h"
#include "inet/networklayer/common/L3Tools.h"
#include "inet/networklayer/ipv4/IcmpHeader.h"
#include "inet/networklayer/ipv4/Ipv4Header_m.h"
#include "inet/networklayer/ipv4/Ipv4Route.h"
#include "inet/transportlayer/common/L4PortTag_m.h"
#include "inet/transportlayer/contract/udp/UdpControlInfo.h"

namespace inet {
namespace aodv {

Define_Module(Aodv);

const int KIND_DELAYEDSEND = 100;

int Aodv::totalNodeCount = 0;
int Aodv::deadNodeCount = 0;
bool Aodv::halfNodesDeadReported = false;
simtime_t Aodv::halfNodesDeadTime = SIMTIME_ZERO;


simsignal_t Aodv::numRouteRequestsSignal = registerSignal("numRouteRequests");
simsignal_t Aodv::numRouteRepliesSignal = registerSignal("numRouteReplies");
simsignal_t Aodv::numRouteErrorsSignal = registerSignal("numRouteErrors");
simsignal_t Aodv::numPathSwitchesSignal = registerSignal("numPathSwitches");
simsignal_t Aodv::numMultiPathsSignal = registerSignal("numMultiPaths");
simsignal_t Aodv::numAodvContorlPacketalSignal = registerSignal("numAodvContorlPackets");
simsignal_t Aodv::numTopsisUsedSignal = registerSignal("numTopsisUsed");  
simsignal_t Aodv::numPathSwitchAttemptsSignal = registerSignal("numPathSwitchAttempts"); 

simsignal_t Aodv::rreqEnergySignal = registerSignal("rreqEnergy");
simsignal_t Aodv::rrepEnergySignal = registerSignal("rrepEnergy");
simsignal_t Aodv::rerrEnergySignal = registerSignal("rerrEnergy");
simsignal_t Aodv::controlMsgEnergySignal = registerSignal("controlMsgEnergy");

simsignal_t Aodv::residualEnergySignal = registerSignal("residualEnergy");
simsignal_t Aodv::macTxEnergySignal = registerSignal("macTxEnergy");
simsignal_t Aodv::macRxEnergySignal = registerSignal("macRxEnergy");
simsignal_t Aodv::macIdleEnergySignal = registerSignal("macIdleEnergy");
simsignal_t Aodv::macSleepEnergySignal = registerSignal("macSleepEnergy");
simsignal_t Aodv::totalMacEnergySignal = registerSignal("totalMacEnergy");

simsignal_t Aodv::nodeDeathSignal = registerSignal("nodeDeath");
simsignal_t Aodv::halfNodesDeadTimeSignal = registerSignal("halfNodesDead");


simsignal_t Aodv::globalRouteRequestsSignal = registerSignal("globalRouteRequests");
simsignal_t Aodv::globalRouteRepliesSignal = registerSignal("globalRouteReplies");
simsignal_t Aodv::globalRouteErrorsSignal = registerSignal("globalRouteErrors");
simsignal_t Aodv::globalhelloSignal = registerSignal("globalhelloPackets");
simsignal_t Aodv::globalControlPacketsSignal = registerSignal("globalControlPackets");


simsignal_t Aodv::helloSignal = registerSignal("numhellos");


simsignal_t Aodv::deadNeighborRatioSignal = registerSignal("deadNeighborRatio");
simsignal_t Aodv::topsisStrategyChangeSignal = registerSignal("topsisStrategyChange");

void Aodv::initialize(int stage)
{
    if (stage == INITSTAGE_ROUTING_PROTOCOLS)
        addressType = getSelfIPAddress().getAddressType(); // needed for handleStartOperation()

    RoutingProtocolBase::initialize(stage);

    if (stage == INITSTAGE_LOCAL) {
        lastBroadcastTime = SIMTIME_ZERO;
        rebootTime = SIMTIME_ZERO;
        rreqId = sequenceNum = 0;
        rreqCount = rerrCount = 0;
        host = getContainingNode(this);
        routingTable.reference(this, "routingTableModule", true);
        interfaceTable.reference(this, "interfaceTableModule", true);
        networkProtocol.reference(this, "networkProtocolModule", true);

        aodvUDPPort = par("udpPort");
        askGratuitousRREP = par("askGratuitousRREP");
        useHelloMessages = par("useHelloMessages");
        destinationOnlyFlag = par("destinationOnlyFlag");
        activeRouteTimeout = par("activeRouteTimeout");
        helloInterval = par("helloInterval");
        allowedHelloLoss = par("allowedHelloLoss");
        netDiameter = par("netDiameter");
        nodeTraversalTime = par("nodeTraversalTime");
        rerrRatelimit = par("rerrRatelimit");
        rreqRetries = par("rreqRetries");
        rreqRatelimit = par("rreqRatelimit");
        timeoutBuffer = par("timeoutBuffer");
        ttlStart = par("ttlStart");
        ttlIncrement = par("ttlIncrement");
        ttlThreshold = par("ttlThreshold");
        localAddTTL = par("localAddTTL");
        jitterPar = &par("jitter");
        periodicJitter = &par("periodicJitter");

        myRouteTimeout = par("myRouteTimeout");
        deletePeriod = par("deletePeriod");
        blacklistTimeout = par("blacklistTimeout");
        netTraversalTime = par("netTraversalTime");
        nextHopWait = par("nextHopWait");
        pathDiscoveryTime = par("pathDiscoveryTime");
        expungeTimer = new cMessage("ExpungeTimer");
        counterTimer = new cMessage("CounterTimer");
        rrepAckTimer = new cMessage("RrepAckTimer");
        blacklistTimer = new cMessage("BlackListTimer");
        if (useHelloMessages)
            helloMsgTimer = new cMessage("HelloMsgTimer");
     
        helloHistorySize = par("helloHistorySize");
        if (helloHistorySize <= 0) helloHistorySize = 3;
        helloTrustDecayBase = par("helloTrustDecayBase");
        if (helloTrustDecayBase <= 0.0) helloTrustDecayBase = 0.7;
   
        WATCH(numRouteRequests);
        WATCH(numRouteReplies);
        WATCH(numRouteErrors);
        WATCH(numAodvContorlPackets);
        WATCH(numhellos);

        WATCH(helloHistorySize);
        WATCH(helloTrustDecayBase);

        rreqEnergyPerByte = par("rreqEnergyPerByte");
        rrepEnergyPerByte = par("rrepEnergyPerByte");
        rerrEnergyPerByte = par("rerrEnergyPerByte");



    
        energyThreshold = par("energyThreshold");
        initialEnergy = par("initialEnergy");
        residualEnergy = initialEnergy;
        macUpdateInterval = par("macUpdateInterval");




               emit(residualEnergySignal, residualEnergy);
       
                      if (totalNodeCount == 0) {
             
                          cModule *network = getContainingNode(this);
                          while (network->getParentModule() != nullptr)
                              network = network->getParentModule();

                  
                          totalNodeCount = network->par("numHosts").intValue();
                         
                      }

    }
    else if (stage == INITSTAGE_ROUTING_PROTOCOLS) {
        networkProtocol->registerHook(0, this);
        host->subscribe(linkBrokenSignal, this);
        usingIpv6 = (routingTable->getRouterIdAsGeneric().getType() == L3Address::IPv6);
        trustUpdateTimer = new cMessage("trustUpdateTimer");
        scheduleAt(simTime() + trustUpdateInterval, trustUpdateTimer);

        macEnergyUpdateTimer = new cMessage("macEnergyUpdateTimer");
        scheduleAt(simTime() + macUpdateInterval, macEnergyUpdateTimer);

      
        neighborStatusMap.clear();
        deadNeighborRatio = 0.0;
        neighborTimeoutMsg = new cMessage("neighborTimeoutCheck");
        scheduleAt(simTime() + helloInterval, neighborTimeoutMsg);

        
        highDeathRatioThreshold = par("highDeathRatioThreshold").doubleValue();
        if (highDeathRatioThreshold <= 0.0)
            highDeathRatioThreshold = 0.3;  

        lastExtendedTOPSISDecision = true; 

     
        WATCH(deadNeighborRatio);

        
        w1 = par("w1");
        w2 = par("w2");
        w3 = par("w3");

      
        ew1 = par("ew1");
        ew2 = par("ew2");

       
        neighborEnergyMap.clear();
        neighborAvgEnergy = residualEnergy; 
        lastNeighborEnergyUpdate = simTime();

       


        numTopsisUsed = 0;
        WATCH(numTopsisUsed);


        numPathSwitchAttempts = 0;
        WATCH(numPathSwitchAttempts);
    }

         deadNeighborRatio = 0.0;
         highDeathRatioThreshold = 0.2; 

}

void Aodv::handleMessageWhenUp(cMessage *msg)
{
    if (msg == macEnergyUpdateTimer) {
           updateMacEnergy();
           checkAndReportNodeDeath(); 
           return;
       }

    
    if (msg == neighborTimeoutMsg) {
        checkNeighborTimeouts();
        return;
    }

       
       if (residualEnergy <= 0.01 || nodeDeathReported) {
           if (msg->isSelfMessage()) {
              
               delete msg;
               return;
           }
       }
    if (msg->isSelfMessage()) {
        if (auto waitForRrep = dynamic_cast<WaitForRrep *>(msg))
            handleWaitForRREP(waitForRrep);
        else if (msg == helloMsgTimer)
            sendHelloMessagesIfNeeded();
        else if (msg == expungeTimer)
            expungeRoutes();
        else if (msg == counterTimer) {
            rreqCount = rerrCount = 0;
            scheduleAfter(1, counterTimer);
        }
        else if (msg == rrepAckTimer)
            handleRREPACKTimer();
        else if (msg == blacklistTimer)
            handleBlackListTimer();
        else if (msg->getKind() == KIND_DELAYEDSEND) {
            auto timer = check_and_cast<PacketHolderMessage *>(msg);
            socket.send(timer->removeOwnedPacket());
            delete timer;
        }
        else if (msg == trustUpdateTimer) {
                    updateAllLinkTrust();
                    scheduleAt(simTime() + trustUpdateInterval, trustUpdateTimer);
                    return;
                }
        else if (msg == macEnergyUpdateTimer) {
              
                          updateMacEnergy();
                          scheduleAt(simTime() + macUpdateInterval, macEnergyUpdateTimer);
                          return;
                      }
        else
            throw cRuntimeError("Unknown self message");
    }
    else
        socket.processMessage(msg);
}

void Aodv::checkIpVersionAndPacketTypeCompatibility(AodvControlPacketType packetType)
{
    switch (packetType) {
        case RREQ:
        case RREP:
        case RERR:
        case RREPACK:
            if (usingIpv6)
                throw cRuntimeError("AODV Control Packet arrived with non-IPv6 packet type %d, but AODV configured for IPv6 routing", packetType);
            break;

        case RREQ_IPv6:
        case RREP_IPv6:
        case RERR_IPv6:
        case RREPACK_IPv6:
            if (!usingIpv6)
                throw cRuntimeError("AODV Control Packet arrived with IPv6 packet type %d, but AODV configured for non-IPv6 routing", packetType);
            break;

        default:
            throw cRuntimeError("AODV Control Packet arrived with undefined packet type: %d", packetType);
    }
}

void Aodv::processPacket(Packet *packet)
{
    
    L3Address sourceAddr = packet->getTag<L3AddressInd>()->getSrcAddress();

    unsigned int arrivalPacketTTL = packet->getTag<HopLimitInd>()->getHopLimit() - 1;
   
    const auto& aodvPacket = packet->popAtFront<AodvControlPacket>();
 
    auto packetType = aodvPacket->getPacketType();
    
    switch (packetType) {
        case RREQ:
        case RREQ_IPv6:
           
            checkIpVersionAndPacketTypeCompatibility(packetType);
          
            handleRREQ(CHK(dynamicPtrCast<Rreq>(aodvPacket->dupShared())), sourceAddr, arrivalPacketTTL);
            delete packet;
            return;

        case RREP:
        case RREP_IPv6:
           
            checkIpVersionAndPacketTypeCompatibility(packetType);
            
            handleRREP(CHK(dynamicPtrCast<Rrep>(aodvPacket->dupShared())), sourceAddr);
            delete packet;
            return;

        case RERR:
        case RERR_IPv6:
           
            checkIpVersionAndPacketTypeCompatibility(packetType);
          
            handleRERR(CHK(dynamicPtrCast<const Rerr>(aodvPacket)), sourceAddr);
            delete packet;
            return;

        case RREPACK:
        case RREPACK_IPv6:
            
            checkIpVersionAndPacketTypeCompatibility(packetType);
          
            handleRREPACK(CHK(dynamicPtrCast<const RrepAck>(aodvPacket)), sourceAddr);
            delete packet;
            return;

        default:
          
            throw cRuntimeError("这个包没有定义，AODV Control Packet arrived with undefined packet type: %d", packetType);
    }
}

INetfilter::IHook::Result Aodv::ensureRouteForDatagram(Packet *datagram)
{

       if (residualEnergy <= 0.01 || nodeDeathReported) {
           EV_INFO << "节点 " << getSelfIPAddress() << " 能量耗尽，丢弃数据包" << endl;
           return DROP; 
       }
    
    const auto& networkHeader = getNetworkProtocolHeader(datagram);
   
    const L3Address& destAddr = networkHeader->getDestinationAddress();
 
    const L3Address& sourceAddr = networkHeader->getSourceAddress();

    if (destAddr.isBroadcast() || routingTable->isLocalAddress(destAddr) || destAddr.isMulticast())
        return ACCEPT;
    else {
      
        
    
        IRoute *route = routingTable->findBestMatchingRoute(destAddr);
    
        AodvRouteData *routeData = route ? dynamic_cast<AodvRouteData *>(route->getProtocolData()) : nullptr;
      
        bool isActive = routeData && routeData->isActive();
     
        if (isActive && !route->getNextHopAsGeneric().isUnspecified()) {
           
            updateValidRouteLifeTime(destAddr, simTime() + activeRouteTimeout);
            updateValidRouteLifeTime(route->getNextHopAsGeneric(), simTime() + activeRouteTimeout);

            return ACCEPT;
        }
        else {
           
            bool isInactive = routeData && !routeData->isActive();
            // A node disseminates a RREQ when it determines that it needs a route
            // to a destination and does not have one available.  This can happen if
            // the destination is previously unknown to the node, or if a previously
            // valid route to the destination expires or is marked as invalid.
         
           
           
            delayDatagram(datagram);
            
            if (!hasOngoingRouteDiscovery(destAddr)) {
               
                if (isInactive)
                    startRouteDiscovery(destAddr, route->getMetric() + ttlIncrement);
                else
                   
                    startRouteDiscovery(destAddr);
            }
            else
                
                EV_DETAIL << "Route discovery is in progress, originator " << getSelfIPAddress() << " target " << destAddr << endl;
            
            return QUEUE;
        }
    }
}

Aodv::Aodv()
{
}

bool Aodv::hasOngoingRouteDiscovery(const L3Address& target)

{
    return containsKey(waitForRREPTimers, target);
}

void Aodv::startRouteDiscovery(const L3Address& target, unsigned timeToLive)
{
    EV_INFO << "Starting route discovery with originator " << getSelfIPAddress() << " and destination " << target << endl;
    
    ASSERT(!hasOngoingRouteDiscovery(target));

    auto rreq = createRREQ(target);

    addressToRreqRetries[target] = 0;

    sendRREQ(rreq, addressType->getBroadcastAddress(), timeToLive);
}

L3Address Aodv::getSelfIPAddress() const
{
    return routingTable->getRouterIdAsGeneric();
}

void Aodv::delayDatagram(Packet *datagram)
{
   
    const auto& networkHeader = getNetworkProtocolHeader(datagram);
    
    EV_DETAIL << "Queuing datagram, source " << networkHeader->getSourceAddress() << " destination " << networkHeader->getDestinationAddress() << endl;
   
    const L3Address& target = networkHeader->getDestinationAddress();
   
    targetAddressToDelayedPackets.insert(std::pair<L3Address, Packet *>(target, datagram));
}

void Aodv::sendRREQ(const Ptr<Rreq>& rreq, const L3Address& destAddr, unsigned int timeToLive)
{

   
        if (residualEnergy <= 0.01 || nodeDeathReported) {
          
            return;
        }

  
   
    if (rreqCount >= rreqRatelimit) {
      
        return;
    }

    auto rrepTimer = waitForRREPTimers.find(rreq->getDestAddr());
    WaitForRrep *rrepTimerMsg = nullptr;
    if (rrepTimer != waitForRREPTimers.end()) {
    
        rrepTimerMsg = rrepTimer->second;
        unsigned int lastTTL = rrepTimerMsg->getLastTTL();
        rrepTimerMsg->setDestAddr(rreq->getDestAddr());

       

        if (timeToLive != 0) {
           
            rrepTimerMsg->setLastTTL(timeToLive);
            rrepTimerMsg->setFromInvalidEntry(true);
            cancelEvent(rrepTimerMsg);
        }
        else if (lastTTL + ttlIncrement < ttlThreshold) {
       
            ASSERT(!rrepTimerMsg->isScheduled());
            timeToLive = lastTTL + ttlIncrement;
            rrepTimerMsg->setLastTTL(lastTTL + ttlIncrement);
        }
        else {
           
            ASSERT(!rrepTimerMsg->isScheduled());
            timeToLive = netDiameter;
            rrepTimerMsg->setLastTTL(netDiameter);
        }
    }
    else {
        
        rrepTimerMsg = new WaitForRrep();
        waitForRREPTimers[rreq->getDestAddr()] = rrepTimerMsg;
        ASSERT(hasOngoingRouteDiscovery(rreq->getDestAddr()));

        timeToLive = ttlStart;
        rrepTimerMsg->setLastTTL(ttlStart);
        rrepTimerMsg->setFromInvalidEntry(false);
        rrepTimerMsg->setDestAddr(rreq->getDestAddr());
    }

    simtime_t ringTraversalTime = 2.0 * nodeTraversalTime * (timeToLive + timeoutBuffer);
    scheduleAfter(ringTraversalTime, rrepTimerMsg);
    
    
    sendAODVPacket(rreq, destAddr, timeToLive, *jitterPar);
    
    rreqCount++;
    numRouteRequests++;
    numAodvContorlPackets++;
    emit(numRouteRequestsSignal, numRouteRequests);
    emit(numAodvContorlPacketalSignal, numAodvContorlPackets++);
    emit(globalRouteRequestsSignal, 1);
    
    updateRreqEnergy(B(rreq->getChunkLength()).get());
}

void Aodv::sendRREP(const Ptr<Rrep>& rrep, const L3Address& destAddr, unsigned int timeToLive)
{
   
      if (residualEnergy <= 0.01 || nodeDeathReported) {
  
          return;
      }

    IRoute *destRoute = routingTable->findBestMatchingRoute(destAddr); 
    const L3Address& nextHop = destRoute->getNextHopAsGeneric();   
    AodvRouteData *destRouteData = check_and_cast<AodvRouteData *>(destRoute->getProtocolData());    
    destRouteData->addPrecursor(nextHop);  
    if (destRoute->getMetric() == 1) {
        // It is possible that a RREP transmission may fail, especially if the
        // RREQ transmission triggering the RREP occurs over a unidirectional
        // link.

        rrep->setAckRequiredFlag(true);

        // when a node detects that its transmission of a RREP message has failed,
        // it remembers the next-hop of the failed RREP in a "blacklist" set.

        failedNextHop = nextHop;

        rescheduleAfter(nextHopWait, rrepAckTimer);
    }
   
    sendAODVPacket(rrep, nextHop, timeToLive, 0);
    numRouteReplies++;
    numAodvContorlPackets++;
    emit(numRouteRepliesSignal, numRouteReplies);
    emit(numAodvContorlPacketalSignal, numAodvContorlPackets++);
    emit(globalRouteRepliesSignal, 1);

    
    updateRrepEnergy(B(rrep->getChunkLength()).get());
}

const Ptr<Rreq> Aodv::createRREQ(const L3Address& destAddr)
{
    auto rreqPacket = makeShared<Rreq>(); // TODO "AODV-RREQ");
    
    rreqPacket->setPacketType(usingIpv6 ? RREQ_IPv6 : RREQ);
    
    rreqPacket->setChunkLength(usingIpv6 ? B(48+1+16+8) : B(24+1+4+8));
    
    rreqPacket->setGratuitousRREPFlag(askGratuitousRREP);
    
    IRoute *lastKnownRoute = routingTable->findBestMatchingRoute(destAddr);

   
    sequenceNum++;

    if (lastKnownRoute && lastKnownRoute->getSource() == this) {
        
        AodvRouteData *routeData = check_and_cast<AodvRouteData *>(lastKnownRoute->getProtocolData());
       
        if (routeData && routeData->hasValidDestNum()) {
           
            rreqPacket->setDestSeqNum(routeData->getDestSeqNum());
           
            rreqPacket->setUnknownSeqNumFlag(false);
        }
        else
            rreqPacket->setUnknownSeqNumFlag(true);
    }
    else
       
        rreqPacket->setUnknownSeqNumFlag(true); // If no sequence number is known, the unknown sequence number flag MUST be set.

    rreqPacket->setDestAddr(destAddr);
    rreqPacket->setOriginatorAddr(getSelfIPAddress());
    rreqPacket->setOriginatorSeqNum(sequenceNum);

   
    rreqId++;
    
    rreqPacket->setRreqId(rreqId);
   
    rreqPacket->setHopCount(0);
    rreqPacket->setBroadcostHopCount(0); 

    
    rreqPacket->setDestOnlyFlag(destinationOnlyFlag);
    rreqPacket->setFirstHopAddr(getSelfIPAddress());  
    RreqIdentifier rreqIdentifier(getSelfIPAddress(), rreqId);
   
    rreqsArrivalTime[rreqIdentifier] = simTime();
 
    rreqPacket->setPathTrust(1.0);  

   
    rreqPacket->setPathMinEnergy(residualEnergy);    
    rreqPacket->setPathAvgEnergy(residualEnergy);    
    rreqPacket->setEnergyNodeCount(1);              

    return rreqPacket;
}

const Ptr<Rrep> Aodv::createRREP(const Ptr<Rreq>& rreq, IRoute *destRoute, IRoute *originatorRoute, const L3Address& lastHopAddr)
{
    auto rrep = makeShared<Rrep>(); // TODO "AODV-RREP");
    rrep->setPacketType(usingIpv6 ? RREP_IPv6 : RREP);
    rrep->setChunkLength(usingIpv6 ? B(44+1+16+8) : B(20+1+4+8));


  

    rrep->setDestAddr(rreq->getDestAddr());

   
    rrep->setOriginatorAddr(rreq->getOriginatorAddr());

    

    if (rreq->getDestAddr() == getSelfIPAddress()) { // node is itself the requested destination
      

        if (!rreq->getUnknownSeqNumFlag() && sequenceNum + 1 == rreq->getDestSeqNum())
            sequenceNum++;
        rrep->setDestSeqNum(sequenceNum);
        rrep->setHopCount(0);
        rrep->setLifeTime(myRouteTimeout.trunc(SIMTIME_MS));

        
        rrep->setBroadcostHopCount(0);        
        rrep->setFirstHopAddr(getSelfIPAddress());  /

        
        rrep->setPathTrust(rreq->getPathTrust());

    
        rrep->setPathMinEnergy(residualEnergy);
        rrep->setPathAvgEnergy(residualEnergy);
        rrep->setEnergyNodeCount(1);

      
    }
    else {
        

        AodvRouteData *destRouteData = check_and_cast<AodvRouteData *>(destRoute->getProtocolData());

       
        if (destRouteData->hasValidDestNum()) {
            rrep->setDestSeqNum(destRouteData->getDestSeqNum());
        }
       。
        rrep->setHopCount(destRoute->getMetric());

        rrep->setLifeTime(destRouteData->getLifeTime());

       
        rrep->setBroadcostHopCount(destRouteData->getAdvertisedHopCount());

       
        AodvRouteData::PathInfo *bestPath = destRouteData->getMostTrustedPath();
        if (!bestPath) {
            bestPath = destRouteData->getBestPath();  

        if (bestPath) {
            
            rrep->setFirstHopAddr(bestPath->lastHop);

          
            rrep->setPathTrust(rreq->getPathTrust() * bestPath->pathTrust);

           
            if (bestPath->pathMinEnergy > 0) {
               
                rrep->setPathMinEnergy(std::min(bestPath->pathMinEnergy, residualEnergy));

              
                double totalEnergy = bestPath->pathAvgEnergy * bestPath->energyNodeCount + residualEnergy;
                int newNodeCount = bestPath->energyNodeCount + 1;
                rrep->setPathAvgEnergy(totalEnergy / newNodeCount);
                rrep->setEnergyNodeCount(newNodeCount);
            } else {
                
                rrep->setPathMinEnergy(std::min(rreq->getPathMinEnergy(), residualEnergy));

              
                double totalEnergy = rreq->getPathAvgEnergy() * rreq->getEnergyNodeCount() + residualEnergy;
                int newNodeCount = rreq->getEnergyNodeCount() + 1;
                rrep->setPathAvgEnergy(totalEnergy / newNodeCount);
                rrep->setEnergyNodeCount(newNodeCount);
            }
        } else {
           
            rrep->setFirstHopAddr(lastHopAddr);
            rrep->setPathTrust(rreq->getPathTrust());
        
            rrep->setPathMinEnergy(std::min(rreq->getPathMinEnergy(), residualEnergy));

           
            double totalEnergy = rreq->getPathAvgEnergy() * rreq->getEnergyNodeCount() + residualEnergy;
            int newNodeCount = rreq->getEnergyNodeCount() + 1;
            rrep->setPathAvgEnergy(totalEnergy / newNodeCount);
            rrep->setEnergyNodeCount(newNodeCount);
        }

    }

    return rrep;
}

const Ptr<Rrep> Aodv::createGratuitousRREP(const Ptr<Rreq>& rreq, IRoute *originatorRoute)
{

    ASSERT(originatorRoute != nullptr);
    auto grrep = makeShared<Rrep>(); // TODO "AODV-GRREP");
    grrep->setPacketType(usingIpv6 ? RREP_IPv6 : RREP);
    grrep->setChunkLength(usingIpv6 ? B(44+1+16+8) : B(20+1+4+8));

    AodvRouteData *routeData = check_and_cast<AodvRouteData *>(originatorRoute->getProtocolData());

    //                         The Hop Count as indicated in the
    //                                  node's route table entry for the
    //                                  originator
    //
    //           The IP address of the node that
    //                                  originated the RREQ
    //
    //     The Originator Sequence Number from
    //                                  the RREQ
    //
    //         The IP address of the Destination
    //                                  node in the RREQ
    //
    //                   The remaining lifetime of the route
    //                                  towards the originator of the RREQ,
    //                                  as known by the intermediate node.

    grrep->setHopCount(originatorRoute->getMetric());
    grrep->setDestAddr(rreq->getOriginatorAddr());
    grrep->setDestSeqNum(rreq->getOriginatorSeqNum());
    grrep->setOriginatorAddr(rreq->getDestAddr());
    grrep->setLifeTime(routeData->getLifeTime());

   
    grrep->setBroadcostHopCount(0);       
    grrep->setFirstHopAddr(getSelfIPAddress());

  
    grrep->setPathTrust(1.0);

    
    grrep->setPathMinEnergy(residualEnergy);
    grrep->setPathAvgEnergy(residualEnergy);
    grrep->setEnergyNodeCount(1);

  
    return grrep;
}

void Aodv::handleRREP(const Ptr<Rrep>& rrep, const L3Address& sourceAddr)
{

   
      if (residualEnergy <= 0.01 || nodeDeathReported) {
          
          return;
      }

    
    updateRrepEnergy(B(rrep->getChunkLength()).get());

    double pathMinEnergy = rrep->getPathMinEnergy();
    double pathAvgEnergy = rrep->getPathAvgEnergy();
    int energyNodeCount = rrep->getEnergyNodeCount();

 

    if (rrep->getOriginatorAddr().isUnspecified()) {
      
        handleHelloMessage(rrep);
        return;
    }

    IRoute *previousHopRoute = routingTable->findBestMatchingRoute(sourceAddr);

    if (!previousHopRoute || previousHopRoute->getSource() != this) {
      
        previousHopRoute = createRoute(sourceAddr, sourceAddr, 1, false, rrep->getDestSeqNum(), true, simTime() + activeRouteTimeout);
    }
    else
        updateRoutingTable(previousHopRoute, sourceAddr, 1, false, rrep->getDestSeqNum(), true, simTime() + activeRouteTimeout);

    
    unsigned int newHopCount = rrep->getHopCount() + 1;
    rrep->setHopCount(newHopCount);

    
    unsigned int newBroadcastHopCount = rrep->getBroadcostHopCount() + 1;
    rrep->setBroadcostHopCount(newBroadcastHopCount);

   
    double linkTrust = calculateLinkTrust(sourceAddr);

    
    double pathTrust = rrep->getPathTrust() * linkTrust;
    rrep->setPathTrust(pathTrust);

   
    if (pathMinEnergy <= 0 || residualEnergy < pathMinEnergy) {
        rrep->setPathMinEnergy(residualEnergy);
    }

    
    if (energyNodeCount > 0 && pathAvgEnergy > 0) {
       
        double totalEnergy = pathAvgEnergy * energyNodeCount + residualEnergy;
        rrep->setPathAvgEnergy(totalEnergy / (energyNodeCount + 1));
        rrep->setEnergyNodeCount(energyNodeCount + 1);
    } else {
        
        rrep->setPathAvgEnergy(residualEnergy);
        rrep->setEnergyNodeCount(1);
    }

   

   
    IRoute *destRoute = routingTable->findBestMatchingRoute(rrep->getDestAddr());
    AodvRouteData *destRouteData = nullptr;
    simtime_t lifeTime = rrep->getLifeTime();
    unsigned int destSeqNum = rrep->getDestSeqNum();

    if (destRoute && destRoute->getSource() == this) { // already exists
        destRouteData = check_and_cast<AodvRouteData *>(destRoute->getProtocolData());

        
        if (!destRouteData->hasValidDestNum()) {
       
            updateRoutingTableWithMultiplePaths(destRoute, sourceAddr, newHopCount, rrep->getFirstHopAddr(),
                                              true, destSeqNum, true, simTime() + lifeTime, pathTrust,
                                              rrep->getPathMinEnergy(), rrep->getPathAvgEnergy(),
                                              rrep->getEnergyNodeCount());
        }
        else if (destSeqNum > destRouteData->getDestSeqNum()) {
         
            updateRoutingTableWithMultiplePaths(destRoute, sourceAddr, newHopCount, rrep->getFirstHopAddr(),
                                              true, destSeqNum, true, simTime() + lifeTime, pathTrust,
                                              rrep->getPathMinEnergy(), rrep->getPathAvgEnergy(),
                                              rrep->getEnergyNodeCount());
        }
        else if (destSeqNum == destRouteData->getDestSeqNum()) {
       
            if (!destRouteData->isActive()) {
             
                updateRoutingTableWithMultiplePaths(destRoute, sourceAddr, newHopCount, rrep->getFirstHopAddr(),
                                                  true, destSeqNum, true, simTime() + lifeTime, pathTrust,
                                                  rrep->getPathMinEnergy(), rrep->getPathAvgEnergy(),
                                                  rrep->getEnergyNodeCount());
            }
            else {
             
                if (!destRouteData->hasLinkDisjointPath(rrep->getFirstHopAddr())) {
                    
                    addAlternatePath(destRoute, sourceAddr, newHopCount, rrep->getFirstHopAddr(),
                                    simTime() + lifeTime, pathTrust,
                                    rrep->getPathMinEnergy(), rrep->getPathAvgEnergy(),
                                    rrep->getEnergyNodeCount());

                }
            }
        }
    }
    else { 
        destRoute = createRoute(rrep->getDestAddr(), sourceAddr, newHopCount, true, destSeqNum, true, simTime() + lifeTime);
        destRouteData = check_and_cast<AodvRouteData *>(destRoute->getProtocolData());

 
        destRouteData->addPath(sourceAddr, newHopCount, rrep->getFirstHopAddr(), simTime() + lifeTime, pathTrust,
                              rrep->getPathMinEnergy(), rrep->getPathAvgEnergy(), rrep->getEnergyNodeCount());

        

       
        destRouteData->setAdvertisedHopCount(newHopCount);
    }

   
    IRoute *originatorRoute = routingTable->findBestMatchingRoute(rrep->getOriginatorAddr());
    if (getSelfIPAddress() != rrep->getOriginatorAddr()) {
        if (originatorRoute && originatorRoute->getSource() == this) {
            AodvRouteData *originatorRouteData = check_and_cast<AodvRouteData *>(originatorRoute->getProtocolData());

           
            simtime_t existingLifeTime = originatorRouteData->getLifeTime();
            originatorRouteData->setLifeTime(std::max(simTime() + activeRouteTimeout, existingLifeTime));
          
            if (simTime() > rebootTime + deletePeriod || rebootTime == 0) {



                if (rrep->getAckRequiredFlag()) {
                    auto rrepACK = createRREPACK();
                    sendRREPACK(rrepACK, sourceAddr);
                    rrep->setAckRequiredFlag(false);
                }

               
                destRouteData->addPrecursor(originatorRoute->getNextHopAsGeneric());

               
                IRoute *nextHopToDestRoute = routingTable->findBestMatchingRoute(destRoute->getNextHopAsGeneric());
                if (nextHopToDestRoute && nextHopToDestRoute->getSource() == this) {
                    AodvRouteData *nextHopToDestRouteData = check_and_cast<AodvRouteData *>(nextHopToDestRoute->getProtocolData());
                    nextHopToDestRouteData->addPrecursor(originatorRoute->getNextHopAsGeneric());
                }
               
                auto outgoingRREP = dynamicPtrCast<Rrep>(rrep->dupShared());

                
                outgoingRREP->setPathTrust(rrep->getPathTrust());
                outgoingRREP->setPathMinEnergy(rrep->getPathMinEnergy());
                outgoingRREP->setPathAvgEnergy(rrep->getPathAvgEnergy());
                outgoingRREP->setEnergyNodeCount(rrep->getEnergyNodeCount());

                
                forwardRREP(outgoingRREP, originatorRoute->getNextHopAsGeneric(), 100);
            }
        }
        else
           
    }
   
    else {
       
        if (hasOngoingRouteDiscovery(rrep->getDestAddr())) {
           

          
            updateRoutingTableWithMultiplePaths(destRoute, sourceAddr, newHopCount, rrep->getFirstHopAddr(),
                                              true, destSeqNum, true, simTime() + lifeTime, pathTrust,
                                              rrep->getPathMinEnergy(), rrep->getPathAvgEnergy(),
                                              rrep->getEnergyNodeCount());

           
            completeRouteDiscovery(rrep->getDestAddr());
        }
    }
}

void Aodv::updateRoutingTable(IRoute *route, const L3Address& nextHop, unsigned int hopCount, bool hasValidDestNum, unsigned int destSeqNum, bool isActive, simtime_t lifeTime)
{
    
    EV_DETAIL << "Updating existing route: " << route << endl;
    route->setNextHop(nextHop);
    route->setMetric(hopCount);
    AodvRouteData *routingData = check_and_cast<AodvRouteData *>(route->getProtocolData());
    ASSERT(routingData != nullptr);
    routingData->setLifeTime(lifeTime);
    routingData->setDestSeqNum(destSeqNum);
    routingData->setIsActive(isActive);
    routingData->setHasValidDestNum(hasValidDestNum);
    
    EV_DETAIL << "Route updated: " << route << endl;
    
    scheduleExpungeRoutes();
}

void Aodv::sendAODVPacket(const Ptr<AodvControlPacket>& aodvPacket, const L3Address& destAddr, unsigned int timeToLive, double delay)
{
    ASSERT(timeToLive != 0);

    const char *className = aodvPacket->getClassName();
  
    Packet *packet = new Packet(!strncmp("inet::", className, 6) ? className + 6 : className, aodvPacket);

    int interfaceId = CHK(interfaceTable->findInterfaceByName(par("interface")))->getInterfaceId(); // TODO Implement: support for multiple interfaces
    packet->addTag<InterfaceReq>()->setInterfaceId(interfaceId);
    packet->addTag<HopLimitReq>()->setHopLimit(timeToLive);
    packet->addTag<L3AddressReq>()->setDestAddress(destAddr);
    packet->addTag<L4PortReq>()->setDestPort(aodvUDPPort);

    if (destAddr.isBroadcast())
        lastBroadcastTime = simTime();
    if (delay == 0)
  
        socket.send(packet);
    else {
        auto *timer = new PacketHolderMessage("aodv-send-jitter", KIND_DELAYEDSEND);
        timer->setOwnedPacket(packet);
        scheduleAfter(delay, timer);
    }
}

void Aodv::socketDataArrived(UdpSocket *socket, Packet *packet)
{
   
    processPacket(packet);
}

void Aodv::socketErrorArrived(UdpSocket *socket, Indication *indication)
{
    EV_WARN << "Ignoring UDP error report " << indication->getName() << endl;
    delete indication;
}

void Aodv::socketClosed(UdpSocket *socket)
{
    if (operationalState == State::STOPPING_OPERATION)
        startActiveOperationExtraTimeOrFinish(par("stopOperationExtraTime"));
}

void Aodv::handleRREQ(const Ptr<Rreq>& rreq, const L3Address& sourceAddr, unsigned int timeToLive)
{
  
        if (residualEnergy <= 0.01 || nodeDeathReported) {
           
            return;
        }
    updateRreqEnergy(B(rreq->getChunkLength()).get());
    double adaptiveThreshold = getAdaptiveEnergyThreshold();
    double energyPercent = (residualEnergy / initialEnergy) * 100.0;

    if (residualEnergy < adaptiveThreshold) {
        EV_WARN << "The node energy is lower than the adaptive threshold(" << residualEnergy << " < " << adaptiveThreshold
                << " mJ)，" << endl;
        return;
    }

   
    if (containsKey(blacklist, sourceAddr)) {
        EV_INFO << "The sending node is on the blacklis " << sourceAddr << ", ignore this RREQ" << endl;
        return;
    }

    // When a node receives a RREQ, it first creates or updates a route to
    // the previous hop without a valid sequence number (see section 6.2).

    IRoute *previousHopRoute = routingTable->findBestMatchingRoute(sourceAddr);

    if (!previousHopRoute || previousHopRoute->getSource() != this) {
        // create without valid sequence number
        previousHopRoute = createRoute(sourceAddr, sourceAddr, 1, false, rreq->getOriginatorSeqNum(), true, simTime() + activeRouteTimeout);
    }
    else
 
        updateRoutingTable(previousHopRoute, sourceAddr, 1, false, rreq->getOriginatorSeqNum(), true, simTime() + activeRouteTimeout);

    // then checks to determine whether it has received a RREQ with the same
    // Originator IP Address and RREQ ID within at least the last PATH_DISCOVERY_TIME.
    // If such a RREQ has been received, the node silently discards the newly received RREQ.
   
    RreqIdentifier rreqIdentifier(rreq->getOriginatorAddr(), rreq->getRreqId());
    auto checkRREQArrivalTime = rreqsArrivalTime.find(rreqIdentifier);
    if (checkRREQArrivalTime != rreqsArrivalTime.end() && simTime() - checkRREQArrivalTime->second <= pathDiscoveryTime) {
        EV_WARN << "some RREQ in PATH_DISCOVERY_TIME=" << pathDiscoveryTime << "drop it" << endl;
        return;it
    }

    // update or create
 
    rreqsArrivalTime[rreqIdentifier] = simTime();

    // First, it first increments the hop count value in the RREQ by one, to
    // account for the new hop through the intermediate node.

    rreq->setHopCount(rreq->getHopCount() + 1);


    if (rreq->getOriginatorAddr() == getSelfIPAddress()) {
   
        rreq->setBroadcostHopCount(0);
        rreq->setFirstHopAddr(getSelfIPAddress());
    } else {
        rreq->setBroadcostHopCount(rreq->getBroadcostHopCount() + 1);
    }


    double linkTrust = calculateLinkTrust(sourceAddr);

   
    double pathTrust = rreq->getPathTrust() * linkTrust;
    rreq->setPathTrust(pathTrust);

 
    if (rreq->getOriginatorAddr() == getSelfIPAddress()) {
        rreq->setPathMinEnergy(residualEnergy);
        rreq->setPathAvgEnergy(residualEnergy);
        rreq->setEnergyNodeCount(1);
    } else {
      
        double currentMinEnergy = rreq->getPathMinEnergy();
        if (currentMinEnergy <= 0 || residualEnergy < currentMinEnergy) {
            rreq->setPathMinEnergy(residualEnergy);
        }

     
        double currentAvgEnergy = rreq->getPathAvgEnergy();
        int nodeCount = rreq->getEnergyNodeCount();

        if (nodeCount > 0 && currentAvgEnergy > 0) {
         
            double totalEnergy = currentAvgEnergy * nodeCount + residualEnergy;
            rreq->setPathAvgEnergy(totalEnergy / (nodeCount + 1));
            rreq->setEnergyNodeCount(nodeCount + 1);
        } else {
           
            rreq->setPathAvgEnergy(residualEnergy);
            rreq->setEnergyNodeCount(1);
        }
    }
    // Then the node searches for a reverse route to the Originator IP Address (see
    // section 6.2), using longest-prefix matching.
    IRoute *reverseRoute = routingTable->findBestMatchingRoute(rreq->getOriginatorAddr());

  
    AodvRouteData *reverseRouteData = nullptr;
    bool isNewRoute = false;

    if (!reverseRoute || reverseRoute->getSource() != this) {
        reverseRoute = createRoute(rreq->getOriginatorAddr(), sourceAddr, rreq->getHopCount(), true, rreq->getOriginatorSeqNum(), true, simTime() + activeRouteTimeout);
        isNewRoute = true;
    } else {
        reverseRouteData = check_and_cast<AodvRouteData *>(reverseRoute->getProtocolData());

        if (rreq->getOriginatorSeqNum() > reverseRouteData->getDestSeqNum()) {
            updateRoutingTableWithMultiplePaths(reverseRoute, sourceAddr, rreq->getHopCount(),
                                              rreq->getFirstHopAddr(), true, rreq->getOriginatorSeqNum(),
                                              true, simTime() + activeRouteTimeout, pathTrust,
                                              rreq->getPathMinEnergy(), rreq->getPathAvgEnergy(),
                                              rreq->getEnergyNodeCount());
        } else if (rreq->getOriginatorSeqNum() == reverseRouteData->getDestSeqNum()) {
            if (!reverseRouteData->hasLinkDisjointPath(rreq->getFirstHopAddr())) { 
                addAlternatePath(reverseRoute, sourceAddr, rreq->getHopCount(),
                               rreq->getFirstHopAddr(), simTime() + activeRouteTimeout, pathTrust,
                               rreq->getPathMinEnergy(), rreq->getPathAvgEnergy(),
                               rreq->getEnergyNodeCount());
            }
        }
    }

   
    IRoute *destRoute = routingTable->findBestMatchingRoute(rreq->getDestAddr());
    AodvRouteData *destRouteData = destRoute ? dynamic_cast<AodvRouteData *>(destRoute->getProtocolData()) : nullptr;

    // check (i)
    if (rreq->getDestAddr() == getSelfIPAddress()) {
        auto rrep = createRREP(rreq, destRoute, reverseRoute, sourceAddr);
        rrep->setBroadcostHopCount(0);  
        rrep->setFirstHopAddr(getSelfIPAddress());  
        rrep->setPathTrust(rreq->getPathTrust());
        rrep->setPathMinEnergy(residualEnergy);
        rrep->setPathAvgEnergy(residualEnergy);
        rrep->setEnergyNodeCount(1);
        // send to the originator
        sendRREP(rrep, rreq->getOriginatorAddr(), 255);
        return; 
    }

 
    if (destRouteData && destRouteData->isActive() && destRouteData->hasValidDestNum() &&
        destRouteData->getDestSeqNum() >= rreq->getDestSeqNum())
    {
        EV_INFO << "我是拥有到目的地路由信息的中间节点: " << rreq->getDestAddr() << endl;
   
        if (destRoute->getNextHopAsGeneric() == sourceAddr) {
            EV_WARN << "这个RREP会形成环路。丢弃它" << endl;
            return;
        }

 
        double routingThreshold = adaptiveThreshold * 1.2; 
        if (residualEnergy < routingThreshold) {
            EV_WARN << "节点能量不足以提供可靠的路由转发 (" << residualEnergy << " < "
                    << routingThreshold << " mJ), 不提供路由信息" << endl;

            // 仍然转发RREQ以寻找其他可能的路径
            if (timeToLive > 0 && (simTime() > rebootTime + deletePeriod || rebootTime == 0)) {
                auto outgoingRREQ = dynamicPtrCast<Rreq>(rreq->dupShared());
                outgoingRREQ->setPathTrust(rreq->getPathTrust());
                outgoingRREQ->setPathMinEnergy(rreq->getPathMinEnergy());
                outgoingRREQ->setPathAvgEnergy(rreq->getPathAvgEnergy());
                outgoingRREQ->setEnergyNodeCount(rreq->getEnergyNodeCount());
                forwardRREQ(outgoingRREQ, timeToLive);
            }
            return;
        }

       
        if (!rreq->getDestOnlyFlag()) {
          
            auto rrep = createRREP(rreq, destRoute, reverseRoute, sourceAddr);
            rrep->setBroadcostHopCount(destRouteData->getAdvertisedHopCount();
            AodvRouteData::PathInfo *bestPath = destRouteData->getMostTrustedPath();  
            if (!bestPath) {
                bestPath = destRouteData->getBestPath();  
            }

            if (bestPath) {
                rrep->setFirstHopAddr(bestPath->lastHop);
                rrep->setPathTrust(rreq->getPathTrust() * bestPath->pathTrust);
                if (bestPath->pathMinEnergy > 0) {

                    rrep->setPathMinEnergy(std::min(bestPath->pathMinEnergy, residualEnergy));

                    double totalEnergy = bestPath->pathAvgEnergy * bestPath->energyNodeCount + residualEnergy;
                    int newNodeCount = bestPath->energyNodeCount + 1;
                    rrep->setPathAvgEnergy(totalEnergy / newNodeCount);
                    rrep->setEnergyNodeCount(newNodeCount);
                } else {
                  
                    rrep->setPathMinEnergy(residualEnergy);
                    rrep->setPathAvgEnergy(residualEnergy);
                    rrep->setEnergyNodeCount(1);
                }
            } else {
                rrep->setFirstHopAddr(L3Address());  
                rrep->setPathTrust(rreq->getPathTrust()); 
                rrep->setPathMinEnergy(residualEnergy);
                rrep->setPathAvgEnergy(residualEnergy);
                rrep->setEnergyNodeCount(1);
            }



            sendRREP(rrep, rreq->getOriginatorAddr(), 255);
            if (rreq->getGratuitousRREPFlag()) {
                IRoute *originatorRoute = routingTable->findBestMatchingRoute(rreq->getOriginatorAddr());
                auto grrep = createGratuitousRREP(rreq, originatorRoute);
                grrep->setBroadcostHopCount(0);
                grrep->setFirstHopAddr(getSelfIPAddress());
                grrep->setPathTrust(1.0);  
                grrep->setPathMinEnergy(residualEnergy);
                grrep->setPathAvgEnergy(residualEnergy);
                grrep->setEnergyNodeCount(1);

                sendGRREP(grrep, rreq->getDestAddr(), 100);
            }

            return; // discard RREQ, in this case, we also do not forward it.
        }
        else
          
    }
    if (timeToLive > 0 && (simTime() > rebootTime + deletePeriod || rebootTime == 0)) {
        if (destRouteData)
            rreq->setDestSeqNum(std::max(destRouteData->getDestSeqNum(), rreq->getDestSeqNum()));
        rreq->setUnknownSeqNumFlag(false);

        auto outgoingRREQ = dynamicPtrCast<Rreq>(rreq->dupShared());
        outgoingRREQ->setPathTrust(rreq->getPathTrust());
        outgoingRREQ->setPathMinEnergy(rreq->getPathMinEnergy());
        outgoingRREQ->setPathAvgEnergy(rreq->getPathAvgEnergy());
        outgoingRREQ->setEnergyNodeCount(rreq->getEnergyNodeCount());

        forwardRREQ(outgoingRREQ, timeToLive);
    }
    else
        EV_WARN << "不转发这个RREQ，因为TTL值<1: " << timeToLive << " 或AODV重启尚未完成" << endl;
}

IRoute *Aodv::createRoute(const L3Address& destAddr, const L3Address& nextHop,
        unsigned int hopCount, bool hasValidDestNum, unsigned int destSeqNum,
        bool isActive, simtime_t lifeTime)
{
    // 创建候选路径集合
    std::vector<AodvRouteData::PathInfo> candidatePaths;

    // 添加当前发现的路径
    AodvRouteData::PathInfo newPath;
    newPath.nextHop = nextHop;
    newPath.hopCount = hopCount;
    newPath.pathTrust = 1.0; // 初始信任值
    newPath.pathMinEnergy = residualEnergy;
    newPath.pathAvgEnergy = residualEnergy;
    newPath.energyNodeCount = 1;
    newPath.expiryTime = lifeTime;
    candidatePaths.push_back(newPath);

    // 根据网络状态决定是否使用扩展TOPSIS
    bool useExpandedTopsis = shouldUseExtendedTOPSIS();

    int bestIndex = 0; // 默认使用第一条路径

    // 即使只有一条路径，如果网络状态适合，也使用TOPSIS评估
    if (useExpandedTopsis) {
        EV_INFO << "扩展TOPSIS在创建主路径时被调用，有" << candidatePaths.size() << "条候选路径" << endl;
        bestIndex = findBestPathIndexUsingTOPSIS(candidatePaths);
    } else {
        EV_INFO << "当前网络状态下不使用扩展TOPSIS评估，直接使用第一条路径" << endl;
    }

    // 使用评估结果
    const auto& bestPath = candidatePaths[bestIndex];

    // create a new route
    IRoute *newRoute = routingTable->createRoute();

    // adding generic fields
    newRoute->setDestination(destAddr);
    newRoute->setNextHop(bestPath.nextHop);
    newRoute->setPrefixLength(addressType->getMaxPrefixLength()); // TODO
    newRoute->setMetric(bestPath.hopCount);
    NetworkInterface *ifEntry = interfaceTable->findInterfaceByName(par("interface")); // TODO IMPLEMENT: multiple interfaces
    if (ifEntry)
        newRoute->setInterface(ifEntry);
    newRoute->setSourceType(IRoute::AODV);
    newRoute->setSource(this);
    AodvRouteData *newProtocolData = new AodvRouteData();
    newProtocolData->setIsActive(isActive);
    newProtocolData->setHasValidDestNum(hasValidDestNum);
    newProtocolData->setDestSeqNum(destSeqNum);
    newProtocolData->setLifeTime(lifeTime);

 
    newProtocolData->addPath(bestPath.nextHop, bestPath.hopCount, bestPath.lastHop,
                           bestPath.expiryTime, bestPath.pathTrust,
                           bestPath.pathMinEnergy, bestPath.pathAvgEnergy,
                           bestPath.energyNodeCount);

    newRoute->setProtocolData(newProtocolData);

    EV_DETAIL << "增加新的路由Adding new route " << newRoute << endl;
    routingTable->addRoute(newRoute);

    scheduleExpungeRoutes();
    return newRoute;
}

void Aodv::receiveSignal(cComponent *source, simsignal_t signalID, cObject *obj, cObject *details)
{
    Enter_Method("%s", cComponent::getSignalName(signalID));

    if (signalID == linkBrokenSignal) {
        EV_DETAIL << "Received link break signal" << endl;
        Packet *datagram = check_and_cast<Packet *>(obj);
        const auto& networkHeader = findNetworkProtocolHeader(datagram);
        if (networkHeader != nullptr) {
            L3Address unreachableAddr = networkHeader->getDestinationAddress();
            if (unreachableAddr.getAddressType() == addressType) ;
                IRoute *route = routingTable->findBestMatchingRoute(unreachableAddr);

                if (route && route->getSource() == this)
                    handleLinkBreakSendRERR(route->getNextHopAsGeneric());
            }
        }
    }
}

void Aodv::handleLinkBreakSendRERR(const L3Address& unreachableAddr)///
{
    IRoute *unreachableRoute = routingTable->findBestMatchingRoute(unreachableAddr);

    if (!unreachableRoute || unreachableRoute->getSource() != this)
        return;

    std::vector<UnreachableNode> unreachableNodes;
    AodvRouteData *unreachableRouteData = check_and_cast<AodvRouteData *>(unreachableRoute->getProtocolData());
    if (unreachableRouteData->isActive()) {
       
        if (switchToAlternatePath(unreachableRoute)) {
            EV_DETAIL << "成功切换到备用路径，不需要发送RERR" << endl;
            return;  
        }

     
        UnreachableNode node;
        node.addr = unreachableAddr;
        node.seqNum = unreachableRouteData->getDestSeqNum();
        unreachableNodes.push_back(node);
    }


    for (int i = 0; i < routingTable->getNumRoutes(); i++) {
        IRoute *route = routingTable->getRoute(i);

        AodvRouteData *routeData = dynamic_cast<AodvRouteData *>(route->getProtocolData());
        if (routeData && routeData->isActive() && route->getNextHopAsGeneric() == unreachableAddr) {
            // AOMDV: 尝试切换到备用路径
            if (switchToAlternatePath(route)) {
                EV_DETAIL << "成功切换到备用路径，不需要为目的地 " << route->getDestinationAsGeneric() << " 发送RERR" << endl;
                continue;  // 成功切换到备用路径，继续检查下一个路由
            }

            // 如果没有可用的备用路径，则继续处理RERR
            if (routeData->hasValidDestNum())
                routeData->setDestSeqNum(routeData->getDestSeqNum() + 1);

            EV_DETAIL << "Marking route to " << route->getDestinationAsGeneric() << " as inactive" << endl;

            routeData->setIsActive(false);
            routeData->setLifeTime(simTime() + deletePeriod);
            scheduleExpungeRoutes();

            UnreachableNode node;
            node.addr = route->getDestinationAsGeneric();
            node.seqNum = routeData->getDestSeqNum();
            unreachableNodes.push_back(node);
        }
    }

    if (rerrCount >= rerrRatelimit) {
        EV_WARN << "一个节点每秒钟发送的 RERR 消息数量不得超过 RERR_RATELIMIT。超出限制时，取消发送 RERR 消息" << endl;
        return;
    }

    if (unreachableNodes.empty())
        return;

    auto rerr = createRERR(unreachableNodes);
    rerrCount++;
    numRouteErrors++;
    numAodvContorlPackets++;
    emit(numRouteErrorsSignal, numRouteErrors);
    emit(numAodvContorlPacketalSignal, numAodvContorlPackets);
    emit(globalRouteErrorsSignal, 1);  // 发射全局RERR信号
    updateRerrEnergy(B(rerr->getChunkLength()).get());

    // broadcast
    EV_INFO << "Broadcasting Route Error message with TTL=1" << endl;
    sendAODVPacket(rerr, addressType->getBroadcastAddress(), 1, *jitterPar);
}

const Ptr<Rerr> Aodv::createRERR(const std::vector<UnreachableNode>& unreachableNodes)
{
    //创造rerr数据包
    auto rerr = makeShared<Rerr>(); // TODO "AODV-RERR");
    rerr->setPacketType(usingIpv6 ? RERR_IPv6 : RERR);

    unsigned int destCount = unreachableNodes.size();
    rerr->setUnreachableNodesArraySize(destCount);

    for (unsigned int i = 0; i < destCount; i++) {
        UnreachableNode node;
        node.addr = unreachableNodes[i].addr;
        node.seqNum = unreachableNodes[i].seqNum;
        rerr->setUnreachableNodes(i, node);
    }

    rerr->setChunkLength(B(4 + destCount * (usingIpv6 ? (4 + 16) : (4 + 4))));

    return rerr;
}

void Aodv::handleRERR(const Ptr<const Rerr>& rerr, const L3Address& sourceAddr)
{
    // 先检查节点是否已经死亡，如果死亡则不处理RERR
       if (residualEnergy <= 0.01 || nodeDeathReported) {
           EV_INFO << "节点 " << getSelfIPAddress() << " 能量耗尽，不处理RERR消息" << endl;
           return;
       }

    EV_INFO << "AODV 路由错误到达，源地址：" << sourceAddr << endl;


    unsigned int unreachableArraySize = rerr->getUnreachableNodesArraySize();
    std::vector<UnreachableNode> unreachableNeighbors;

    for (int i = 0; i < routingTable->getNumRoutes(); i++) {
        IRoute *route = routingTable->getRoute(i);
        AodvRouteData *routeData = route ? dynamic_cast<AodvRouteData *>(route->getProtocolData()) : nullptr;

        if (!routeData)
            continue;



        if (routeData->isActive() && route->getNextHopAsGeneric() == sourceAddr) {
            for (unsigned int j = 0; j < unreachableArraySize; j++) {
                if (route->getDestinationAsGeneric() == rerr->getUnreachableNodes(j).addr) {
                

                    routeData->setDestSeqNum(rerr->getUnreachableNodes(j).seqNum);
                    routeData->setIsActive(false); // it means invalid, see 3. AODV Terminology p.3. in RFC 3561
                    routeData->setLifeTime(simTime() + deletePeriod);


                    if (routeData->getPrecursorList().size() > 0) {
                        UnreachableNode node;
                        node.addr = route->getDestinationAsGeneric();
                        node.seqNum = routeData->getDestSeqNum();
                        unreachableNeighbors.push_back(node);
                    }
                    scheduleExpungeRoutes();
                }
            }
        }
    }

    //遍历本地路由表，检查每个路由条目。

    //对于每个活跃的路由条目，如果其下一跳是RERR的源地址，就检查是否匹配RERR中的不可达节点。

    //如果匹配，更新路由条目：

    //设置新的目的地序列号
    //将路由标记为非活跃（无效）
    //更新生存时间
    //如果更新的路由有前驱节点，将其添加到不可达邻居列表中。

    //检查是否超过RERR发送速率限制。

    //如果有不可达邻居，且不在删除期内，创建新的RERR消息并广播。
    if (rerrCount >= rerrRatelimit) {
        EV_WARN << "节点每秒钟生成的 RERR 消息不得超过 RERR_RATELIMIT。取消发送 RERR。" << endl;
        return;
    }

    if (unreachableNeighbors.size() > 0 && (simTime() > rebootTime + deletePeriod || rebootTime == 0)) {
        EV_INFO << "发送 RERR 以通知我们的邻居链路中断。" << endl;
        auto newRERR = createRERR(unreachableNeighbors);
        sendAODVPacket(newRERR, addressType->getBroadcastAddress(), 1, 0);
        rerrCount++;
        numRouteErrors++;
        numAodvContorlPackets++;
        emit(numRouteErrorsSignal, numRouteErrors);
        emit(numAodvContorlPacketalSignal,numAodvContorlPackets);
        emit(globalRouteErrorsSignal, 1);  // 发射全局RERR信号
    }
}

void Aodv::handleStartOperation(LifecycleOperation *operation)
{
    rebootTime = simTime();

    socket.setOutputGate(gate("socketOut"));
    socket.setCallback(this);
    socket.bind(L3Address(), aodvUDPPort);
    socket.setBroadcast(true);
    if (useHelloMessages)
        scheduleAfter(helloInterval - *periodicJitter, helloMsgTimer);

    scheduleAfter(1, counterTimer);
}

void Aodv::handleStopOperation(LifecycleOperation *operation)
{
    
    socket.close();
    clearState();
}

void Aodv::handleCrashOperation(LifecycleOperation *operation)
{
   
    socket.destroy();
    clearState();
}

void Aodv::clearState()
{
    
    rerrCount = rreqCount = rreqId = sequenceNum = 0;
  
    addressToRreqRetries.clear();
   
    for (auto& elem : waitForRREPTimers)
        cancelAndDelete(elem.second);

   
    targetAddressToDelayedPackets.clear();

    waitForRREPTimers.clear();
    rreqsArrivalTime.clear();
  
    if (useHelloMessages)
        cancelEvent(helloMsgTimer);
    if (expungeTimer)
        cancelEvent(expungeTimer);
    if (counterTimer)
        cancelEvent(counterTimer);
    if (blacklistTimer)
        cancelEvent(blacklistTimer);
    if (rrepAckTimer)
        cancelEvent(rrepAckTimer);
}

void Aodv::handleWaitForRREP(WaitForRrep *rrepTimer)
{
   
    EV_INFO << "We didn't get any Route Reply within RREP timeout" << endl;
    L3Address destAddr = rrepTimer->getDestAddr();
    ASSERT(containsKey(addressToRreqRetries, destAddr));
    if (addressToRreqRetries[destAddr] == rreqRetries) {
        cancelRouteDiscovery(destAddr);
        EV_WARN << "Re-discovery attempts for node " << destAddr << " reached RREQ_RETRIES= " << rreqRetries << " limit. Stop sending RREQ." << endl;
        return;
    }

    auto rreq = createRREQ(destAddr);
    if (rrepTimer->getLastTTL() == netDiameter) // netDiameter is the maximum TTL value
        addressToRreqRetries[destAddr]++;
    sendRREQ(rreq, addressType->getBroadcastAddress(), 0);
}

void Aodv::forwardRREP(const Ptr<Rrep>& rrep, const L3Address& destAddr, unsigned int timeToLive)
{
    EV_INFO << "转发路由回复消息，TTL = " << timeToLive << endl;
    double adaptiveThreshold = getAdaptiveEnergyThreshold();
    if (residualEnergy < adaptiveThreshold) {
        double forwardProb = residualEnergy / adaptiveThreshold;
        double random = dblrand(); 

        if (random > forwardProb) {
            EV_WARN << "节点能量低于自适应阈值(" << residualEnergy << " < " << adaptiveThreshold
                    << " mJ)，根据概率(" << forwardProb << ")决定不转发RREP以节省能量" << endl;
            return;
        }

        EV_DETAIL << "尽管能量较低，但基于概率(" << forwardProb << ")决定转发RREP" << endl;
    }

    // 更新能量信息
    // 更新最小能量
    double currentMinEnergy = rrep->getPathMinEnergy();
    if (currentMinEnergy <= 0 || residualEnergy < currentMinEnergy) {
        rrep->setPathMinEnergy(residualEnergy);
    }

    // 更新平均能量
    double currentAvgEnergy = rrep->getPathAvgEnergy();
    int nodeCount = rrep->getEnergyNodeCount();

    if (nodeCount > 0 && currentAvgEnergy > 0) {
        // 计算新的平均能量
        double totalEnergy = currentAvgEnergy * nodeCount + residualEnergy;
        rrep->setPathAvgEnergy(totalEnergy / (nodeCount + 1));
        rrep->setEnergyNodeCount(nodeCount + 1);
    } else {
        // 如果是首次设置
        rrep->setPathAvgEnergy(residualEnergy);
        rrep->setEnergyNodeCount(1);
    }

    // 增加跳数
    rrep->setHopCount(rrep->getHopCount() + 1);

    // 发送AODV控制包
    sendAODVPacket(rrep, destAddr, timeToLive, *jitterPar);

    EV_DETAIL << "转发的RREP能量信息: 最小能量=" << rrep->getPathMinEnergy()
              << " mJ, 平均能量=" << rrep->getPathAvgEnergy()
              << " mJ, 节点数=" << rrep->getEnergyNodeCount() << endl;
}

void Aodv::forwardRREQ(const Ptr<Rreq>& rreq, unsigned int timeToLive)
{
    EV_INFO << "转发路由请求消息，TTL = " << timeToLive << endl;

    // 使用自适应能量阈值进行判断
    double adaptiveThreshold = getAdaptiveEnergyThreshold();

    // 如果剩余能量低于自适应阈值，则不转发RREQ，减少能量消耗
    if (residualEnergy < adaptiveThreshold) {
        EV_WARN << "节点能量低于自适应阈值(" << residualEnergy << " < " << adaptiveThreshold
                << " mJ)，不转发RREQ以节省能量" << endl;
        return;
    }

    // 计算转发决策分数 - 综合考虑能量状态
    double energyRatio = residualEnergy / initialEnergy;
    double avgEnergyRatio = neighborAvgEnergy > 0 ? (residualEnergy / neighborAvgEnergy) : 1.0;

    // 能量决策分数，范围0-1，越大越倾向于转发
    double energyScore = 0.6 * energyRatio + 0.4 * avgEnergyRatio;

    // 记录决策过程
    EV_DETAIL << "转发决策: 能量比例=" << energyRatio
              << ", 与邻居平均能量比=" << avgEnergyRatio
              << ", 能量决策分数=" << energyScore << endl;

    // 对低能量节点应用概率转发策略以减少参与路由
    if (energyScore < 0.4) {
        // 低能量节点有较大概率不转发
        double forwardProb = energyScore * 1.5; // 最大概率0.6
        double random = dblrand(); // 生成0-1之间的随机数

        if (random > forwardProb) {
            EV_WARN << "基于能量保护策略不转发RREQ(概率=" << forwardProb
                    << ", 随机值=" << random << ")" << endl;
            return;
        }

        EV_DETAIL << "尽管能量较低，但基于概率仍决定转发RREQ(概率="
                  << forwardProb << ", 随机值=" << random << ")" << endl;
    }

    // 当前节点能量状态记录
    EV_DETAIL << "转发RREQ前的节点能量状态: " << residualEnergy << "mJ / " << initialEnergy << "mJ ("
              << (residualEnergy / initialEnergy * 100) << "%)" << endl;

    // 更新能量信息到RREQ
    // 更新最小能量
    double currentMinEnergy = rreq->getPathMinEnergy();
    if (currentMinEnergy <= 0 || residualEnergy < currentMinEnergy) {
        rreq->setPathMinEnergy(residualEnergy);
    }

    // 更新平均能量
    double currentAvgEnergy = rreq->getPathAvgEnergy();
    int nodeCount = rreq->getEnergyNodeCount();

    if (nodeCount > 0 && currentAvgEnergy > 0) {
        // 计算新的平均能量
        double totalEnergy = currentAvgEnergy * nodeCount + residualEnergy;
        rreq->setPathAvgEnergy(totalEnergy / (nodeCount + 1));
        rreq->setEnergyNodeCount(nodeCount + 1);
    } else {
        // 如果是首次设置
        rreq->setPathAvgEnergy(residualEnergy);
        rreq->setEnergyNodeCount(1);
    }

    EV_DETAIL << "更新RREQ能量信息: 最小能量=" << rreq->getPathMinEnergy()
              << " mJ, 平均能量=" << rreq->getPathAvgEnergy()
              << " mJ, 节点数=" << rreq->getEnergyNodeCount() << endl;

    // 发送AODV控制包
    sendAODVPacket(rreq, addressType->getBroadcastAddress(), timeToLive, *jitterPar);
}

void Aodv::completeRouteDiscovery(const L3Address& target)
{
    //完成路由发现过程
    //重新注入之前因等待路由而延迟的数据包
    //清理相关的定时器和数据结构
    EV_DETAIL << "完成路由发现，发起者: " << getSelfIPAddress() << ", target " << target << endl;
    ASSERT(hasOngoingRouteDiscovery(target));

    auto lt = targetAddressToDelayedPackets.lower_bound(target);
    auto ut = targetAddressToDelayedPackets.upper_bound(target);

    // reinject the delayed datagrams
    for (auto it = lt; it != ut; it++) {
        Packet *datagram = it->second;
        const auto& networkHeader = getNetworkProtocolHeader(datagram);
        EV_DETAIL << "Sending queued datagram: source 发送排队队列信息" << networkHeader->getSourceAddress() << ", destination " << networkHeader->getDestinationAddress() << endl;
        networkProtocol->reinjectQueuedDatagram(datagram);
    }

    // clear the multimap
    targetAddressToDelayedPackets.erase(lt, ut);

    // we have a route for the destination, thus we must cancel the WaitForRREPTimer events
    auto waitRREPIter = waitForRREPTimers.find(target);
    ASSERT(waitRREPIter != waitForRREPTimers.end());
    cancelAndDelete(waitRREPIter->second);
    waitForRREPTimers.erase(waitRREPIter);
}

void Aodv::sendGRREP(const Ptr<Rrep>& grrep, const L3Address& destAddr, unsigned int timeToLive)
{
    EV_INFO << "发送路由回应Sending gratuitous Route Reply to " << destAddr << endl;

    IRoute *destRoute = routingTable->findBestMatchingRoute(destAddr);
    const L3Address& nextHop = destRoute->getNextHopAsGeneric();

    sendAODVPacket(grrep, nextHop, timeToLive, 0);
}

const Ptr<Rrep> Aodv::createHelloMessage()
{

    auto helloMessage = makeShared<Rrep>(); // TODO 使用 "AODV-HELLO"标识？
    helloMessage->setPacketType(usingIpv6 ? RREP_IPv6 : RREP);
    helloMessage->setChunkLength(usingIpv6 ? B(44) : B(20));
    helloMessage->setDestAddr(getSelfIPAddress());
    helloMessage->setDestSeqNum(sequenceNum);
    helloMessage->setHopCount(0);
    helloMessage->setLifeTime(allowedHelloLoss * helloInterval);

    // 只添加节点剩余能量信息
    helloMessage->setPathMinEnergy(residualEnergy);  // 使用pathMinEnergy字段传递节点的剩余能量

    EV_DETAIL << "创建Hello消息，包含能量信息: " << residualEnergy << " mJ" << endl;
    return helloMessage;
}

void Aodv::sendHelloMessagesIfNeeded()
{
    ASSERT(useHelloMessages);
  
    bool hasActiveRoute = false;

    //检查是否有活跃路由
    for (int i = 0; i < routingTable->getNumRoutes(); i++) {
        IRoute *route = routingTable->getRoute(i);
        if (route->getSource() == this) {
            AodvRouteData *routeData = check_and_cast<AodvRouteData *>(route->getProtocolData());
            if (routeData->isActive()) {
                hasActiveRoute = true;
                break;
            }
        }
    }
    // 如果有活跃路由且满足发送条件，则发送 Hello 消息
    if (hasActiveRoute && (lastBroadcastTime == 0 || simTime() - lastBroadcastTime > helloInterval)) {
        EV_INFO << "现在是 Hello 时间，广播 Hello 消息，TTL=1。" << endl;
        auto helloMessage = createHelloMessage();
        sendAODVPacket(helloMessage, addressType->getBroadcastAddress(), 1, 0);
    }
    numhellos++;
    numAodvContorlPackets++;
    emit(helloSignal, numhellos);
    emit(numAodvContorlPacketalSignal, numAodvContorlPackets);
    emit(globalhelloSignal, 1);
    scheduleAfter(helloInterval - *periodicJitter, helloMsgTimer);
}

void Aodv::handleHelloMessage(const Ptr<Rrep>& helloMessage)
{
    const L3Address& helloOriginatorAddr = helloMessage->getDestAddr();
    HelloReceptionRecord& record = helloReceptionHistory[helloOriginatorAddr];
    record.lastHelloTime = simTime();
    record.recentReceptions.push_front(true);
    if (record.recentReceptions.size() > helloHistorySize) {
            record.recentReceptions.pop_back();
        }
    IRoute *routeHelloOriginator = routingTable->findBestMatchingRoute(helloOriginatorAddr);


    unsigned int latestDestSeqNum = helloMessage->getDestSeqNum();
    simtime_t newLifeTime = simTime() + allowedHelloLoss * helloInterval;

    // 从Hello消息中提取邻居节点的剩余能量
    double neighborEnergy = helloMessage->getPathMinEnergy();

    // 更新邻居能量信息 - 只有当能量值大于0时才更新
    if (neighborEnergy > 0) {
        EV_DETAIL << "从Hello消息中提取到邻居 " << helloOriginatorAddr
                  << " 的能量信息: " << neighborEnergy << " mJ" << endl;
        updateNeighborEnergyInfo(helloOriginatorAddr, neighborEnergy);
    } else {
        EV_WARN << "从邻居 " << helloOriginatorAddr
                << " 收到Hello消息，但没有有效的能量信息" << endl;
    }

    // 更新邻居状态
    auto& neighborStatus = neighborStatusMap[helloOriginatorAddr];

    // 如果邻居之前被标记为死亡，现在恢复活动
    bool wasMarkedDead = neighborStatus.isDead;

    // 更新状态信息
    neighborStatus.lastHeardTime = simTime();
    neighborStatus.isDead = false;
    neighborStatus.lastEnergy = neighborEnergy;
    if (neighborStatus.isNew || wasMarkedDead) {
        if (wasMarkedDead) {
            neighborStatus.wasDeadBefore = true;
            EV_INFO << "邻居 " << helloOriginatorAddr << " 从死亡状态恢复" << endl;
        }

        neighborStatus.isNew = false;

        // 更新死亡邻居比率
        updateDeadNeighborRatio();
    }

    if (routeHelloOriginator && routeHelloOriginator->getSource() == this) {
        // 更新现有路由
        AodvRouteData *routeData = check_and_cast<AodvRouteData *>(routeHelloOriginator->getProtocolData());

        bool hasChanges = false;

    
        if (routeData->getLifeTime() < newLifeTime) {
            routeData->setLifeTime(newLifeTime);
            hasChanges = true;
        }

        // 如果报告的序列号较新，则更新
        if (routeData->getDestSeqNum() < latestDestSeqNum) {
            routeData->setDestSeqNum(latestDestSeqNum);
            routeData->setHasValidDestNum(true);
            hasChanges = true;
        }

        // 如果路由当前不活跃，将其激活
        if (!routeData->isActive()) {
            routeData->setIsActive(true);
            hasChanges = true;
        }

        if (hasChanges) {
            EV_DETAIL << "更新Hello消息来源的路由条目: " << routeHelloOriginator << endl;
        }
    }
    else if (!routeHelloOriginator || routeHelloOriginator->getSource() != this) {
        // 创建新路由
        IRoute *newRoute = createRoute(helloOriginatorAddr, helloOriginatorAddr, 1, true, latestDestSeqNum, true, newLifeTime);

        if (newRoute) {
            EV_DETAIL << "创建Hello消息来源的路由条目: " << newRoute << endl;
        }
    }
    else {
        EV_DETAIL << "忽略Hello消息" << endl;
    }
}


//清理过期的路由。
void Aodv::expungeRoutes()
{
    for (int i = 0; i < routingTable->getNumRoutes(); i++) {
        IRoute *route = routingTable->getRoute(i);
        if (route->getSource() == this) {
            AodvRouteData *routeData = check_and_cast<AodvRouteData *>(route->getProtocolData());
            ASSERT(routeData != nullptr);
            if (routeData->getLifeTime() <= simTime()) {
                if (routeData->isActive()) {
                    EV_DETAIL << "Route to " << route->getDestinationAsGeneric() << "已过期并设置为非活动状态。将在 DELETE_PERIOD 时间后删除。" << endl;
                  
                    routeData->setIsActive(false);
                    routeData->setLifeTime(simTime() + deletePeriod);
                }
                else {
                 
                    if (hasOngoingRouteDiscovery(route->getDestinationAsGeneric())) {
                        EV_DETAIL << "Route to " << route->getDestinationAsGeneric() << " 已过期并处于非活动状态，但我们正在等待到这个目的地的 RREP，因此我们将其生命周期延长 2 * NET_TRAVERSAL_TIME。" << endl;
                        routeData->setLifeTime(simTime() + 2 * netTraversalTime);
                    }
                    else {
                        EV_DETAIL << "Route to " << route->getDestinationAsGeneric() << " 已过期并处于非活动状态，并且我们不再期待到这个目的地的 RREP，因此我们删除该路由。" << endl;
                        routingTable->deleteRoute(route);
                    }
                }
            }
        }
    }
    scheduleExpungeRoutes();
}

//安排下一次路由清理的时间
void Aodv::scheduleExpungeRoutes()
{
    simtime_t nextExpungeTime = SimTime::getMaxTime();
    for (int i = 0; i < routingTable->getNumRoutes(); i++) {
        IRoute *route = routingTable->getRoute(i);

        if (route->getSource() == this) {
            AodvRouteData *routeData = check_and_cast<AodvRouteData *>(route->getProtocolData());
            ASSERT(routeData != nullptr);

            if (routeData->getLifeTime() < nextExpungeTime)
                nextExpungeTime = routeData->getLifeTime();
        }
    }
    if (nextExpungeTime == SimTime::getMaxTime()) {
        if (expungeTimer->isScheduled())
            cancelEvent(expungeTimer);
    }
    else {
        
        if (nextExpungeTime <= simTime()) {
            
            nextExpungeTime = simTime() + 0.000001;
            EV_WARN << "ExpungeTimer时间点已过去，调整为当前时间后的下一个可能时间点" << endl;
        }

        if (!expungeTimer->isScheduled())
            scheduleAt(nextExpungeTime, expungeTimer);
        else {
            if (expungeTimer->getArrivalTime() != nextExpungeTime) {
                rescheduleAt(nextExpungeTime, expungeTimer);
            }
        }
    }
}

//功能：处理数据包转发
INetfilter::IHook::Result Aodv::datagramForwardHook(Packet *datagram)
{

  
        if (residualEnergy <= 0.01 || nodeDeathReported) {
            EV_INFO << "节点 " << getSelfIPAddress() << " 能量耗尽，不转发数据包" << endl;
            return DROP; 
        }

    Enter_Method("datagramForwardHook");
    const auto& networkHeader = getNetworkProtocolHeader(datagram);
    const L3Address& destAddr = networkHeader->getDestinationAddress();
    const L3Address& sourceAddr = networkHeader->getSourceAddress();
    IRoute *ipSource = routingTable->findBestMatchingRoute(sourceAddr);


    recordPacketForwarding(sourceAddr, true);

    if (destAddr.isBroadcast() || routingTable->isLocalAddress(destAddr) || destAddr.isMulticast()) {
        if (routingTable->isLocalAddress(destAddr) && ipSource && ipSource->getSource() == this)
            updateValidRouteLifeTime(ipSource->getNextHopAsGeneric(), simTime() + activeRouteTimeout);

        return ACCEPT;
    }

    IRoute *routeDest = routingTable->findBestMatchingRoute(destAddr);
    AodvRouteData *routeDestData = routeDest ? dynamic_cast<AodvRouteData *>(routeDest->getProtocolData()) : nullptr;

    updateValidRouteLifeTime(sourceAddr, simTime() + activeRouteTimeout);
    updateValidRouteLifeTime(destAddr, simTime() + activeRouteTimeout);

    if (routeDest && routeDest->getSource() == this)
        updateValidRouteLifeTime(routeDest->getNextHopAsGeneric(), simTime() + activeRouteTimeout);
    if (ipSource && ipSource->getSource() == this)
        updateValidRouteLifeTime(ipSource->getNextHopAsGeneric(), simTime() + activeRouteTimeout);

    EV_INFO << "我们无法转发数据报，因为我们没有针对该目的地的活动路由。" << destAddr << endl;
    if (routeDest && routeDestData && !routeDestData->isActive()) { // exists but is not active
        
        if (routeDestData->hasValidDestNum())
            routeDestData->setDestSeqNum(routeDestData->getDestSeqNum() + 1);

        routeDestData->setLifeTime(simTime() + deletePeriod);

        sendRERRWhenNoRouteToForward(destAddr);
    }
    else if (!routeDest || routeDest->getSource() != this) // doesn't exist at all
        sendRERRWhenNoRouteToForward(destAddr);

    return ACCEPT;
}

void Aodv::sendRERRWhenNoRouteToForward(const L3Address& unreachableAddr)

{
    if (rerrCount >= rerrRatelimit) {
        EV_WARN << "节点每秒生成的 RERR 消息不得超过 RERR_RATELIMIT。正在取消发送 RERR。" << endl;
        return;
    }
    std::vector<UnreachableNode> unreachableNodes;
    UnreachableNode node;
    node.addr = unreachableAddr;

    IRoute *unreachableRoute = routingTable->findBestMatchingRoute(unreachableAddr);
    AodvRouteData *unreachableRouteData = unreachableRoute ? dynamic_cast<AodvRouteData *>(unreachableRoute->getProtocolData()) : nullptr;

    if (unreachableRouteData && unreachableRouteData->hasValidDestNum())
        node.seqNum = unreachableRouteData->getDestSeqNum();
    else
        node.seqNum = 0;

    unreachableNodes.push_back(node);
    auto rerr = createRERR(unreachableNodes);
    rerrCount++;
    numRouteErrors++;
    numAodvContorlPackets++;
    emit(numRouteErrorsSignal, numRouteErrors);
    emit(numAodvContorlPacketalSignal, numAodvContorlPackets);
    EV_INFO << "广播路由错误消息，TTL=1" << endl;
    sendAODVPacket(rerr, addressType->getBroadcastAddress(), 1, *jitterPar); // TODO unicast if there exists a route to the source
}

void Aodv::cancelRouteDiscovery(const L3Address& destAddr)
//功能：取消到特定目的地的路由发现过程。
{
    ASSERT(hasOngoingRouteDiscovery(destAddr));
    auto lt = targetAddressToDelayedPackets.lower_bound(destAddr);
    auto ut = targetAddressToDelayedPackets.upper_bound(destAddr);
    for (auto it = lt; it != ut; it++)
        networkProtocol->dropQueuedDatagram(it->second);

    targetAddressToDelayedPackets.erase(lt, ut);

    auto waitRREPIter = waitForRREPTimers.find(destAddr);
    ASSERT(waitRREPIter != waitForRREPTimers.end());
    cancelAndDelete(waitRREPIter->second);
    waitForRREPTimers.erase(waitRREPIter);
}

bool Aodv::updateValidRouteLifeTime(const L3Address& destAddr, simtime_t lifetime)
//功能：更新有效路由的生存时间。
{
    IRoute *route = routingTable->findBestMatchingRoute(destAddr);
    if (route && route->getSource() == this) {
        AodvRouteData *routeData = check_and_cast<AodvRouteData *>(route->getProtocolData());
        if (routeData->isActive()) {
            simtime_t newLifeTime = std::max(routeData->getLifeTime(), lifetime);
            EV_DETAIL << "更新 " << route << " 存活时间为 " << newLifeTime << endl;
            routeData->setLifeTime(newLifeTime);
            return true;
        }
    }
    return false;
}

const Ptr<RrepAck> Aodv::createRREPACK()
{
    auto rrepAck = makeShared<RrepAck>(); // TODO "AODV-RREPACK");
    rrepAck->setPacketType(usingIpv6 ? RREPACK_IPv6 : RREPACK);
    return rrepAck;
}

void Aodv::sendRREPACK(const Ptr<RrepAck>& rrepACK, const L3Address& destAddr)
{
    EV_INFO << "Sending Route Reply ACK to " << destAddr << endl;
    sendAODVPacket(rrepACK, destAddr, 100, 0);
  
}

void Aodv::handleRREPACK(const Ptr<const RrepAck>& rrepACK, const L3Address& neighborAddr)
{
 
    if (rrepAckTimer->isScheduled()) {
        EV_INFO << "RREP-ACK 来自与" << neighborAddr << endl;

        IRoute *route = routingTable->findBestMatchingRoute(neighborAddr);
        if (route && route->getSource() == this) {
            EV_DETAIL << "Marking route " << route << " as active" << endl;
            AodvRouteData *routeData = check_and_cast<AodvRouteData *>(route->getProtocolData());
            routeData->setIsActive(true);
            cancelEvent(rrepAckTimer);
        }
    }
}

void Aodv::handleRREPACKTimer()
{

    EV_INFO << "RREP-ACK 在超时时间内未到达。正在添加。 " << failedNextHop << " 到黑名单" << endl;

    blacklist[failedNextHop] = simTime() + blacklistTimeout; // lifetime

    if (!blacklistTimer->isScheduled())
        scheduleAfter(blacklistTimeout, blacklistTimer);
}

void Aodv::handleBlackListTimer()
{
    simtime_t nextTime = SimTime::getMaxTime();

    for (auto it = blacklist.begin(); it != blacklist.end();) {
        auto current = it++;

        // Nodes are removed from the blacklist set after a BLACKLIST_TIMEOUT period
        if (current->second <= simTime()) {
            EV_DETAIL << " 黑名单的生存时间已过期，地址 " << current->first << " 将从黑名单中移除" << endl;
            blacklist.erase(current);
        }
        else if (nextTime > current->second)
            nextTime = current->second;
    }

    if (nextTime != SimTime::getMaxTime())
        scheduleAt(nextTime, blacklistTimer);
}

Aodv::~Aodv()
{
    clearState();
    delete helloMsgTimer;
    delete expungeTimer;
    delete counterTimer;
    delete rrepAckTimer;
    delete blacklistTimer;
    delete trustUpdateTimer;
    delete macEnergyUpdateTimer;
    delete neighborTimeoutMsg;
    // 清空Hello接收历史记录
     helloReceptionHistory.clear();
}

void Aodv::finish()
{
    // 记录统计信息
    recordScalar("numRouteRequests", numRouteRequests);
    recordScalar("numRouteReplies", numRouteReplies);
    recordScalar("numRouteErrors", numRouteErrors);
    recordScalar("numAodvContorlPackets", numAodvContorlPackets);
    recordScalar("numhellos", numhellos);
    // 记录AODV控制消息能耗统计
    recordScalar("totalRreqEnergy", totalRreqEnergy);
    recordScalar("totalRrepEnergy", totalRrepEnergy);
    recordScalar("totalRerrEnergy", totalRerrEnergy);
    recordScalar("totalControlMsgEnergy", totalControlMsgEnergy);

    // 记录邻居状态和TOPSIS策略统计
    recordScalar("deadNeighborRatio", deadNeighborRatio);
    recordScalar("numTopsisUsed", numTopsisUsed);
    recordScalar("numPathSwitches", numPathSwitches);
    recordScalar("numPathSwitchAttempts", numPathSwitchAttempts);

    // 清理邻居状态跟踪相关资源
    if (neighborTimeoutMsg) {
        cancelAndDelete(neighborTimeoutMsg);
        neighborTimeoutMsg = nullptr;
    }

    // 调用基类的finish
    RoutingProtocolBase::finish();
    // 发射全局控制包总数
    long totalControlPackets = numRouteRequests + numRouteReplies + numRouteErrors + numhellos;
    emit(globalControlPacketsSignal, totalControlPackets);
}

// 添加AOMDV相关的方法实现

bool Aodv::switchToAlternatePath(IRoute *route)
{
    // 记录尝试切换路径的次数
    numPathSwitchAttempts++;
    emit(numPathSwitchAttemptsSignal, numPathSwitchAttempts);

    if (!route)
        return false;

    AodvRouteData *routeData = check_and_cast<AodvRouteData *>(route->getProtocolData());
    const std::vector<AodvRouteData::PathInfo>& paths = routeData->getPaths();

    if (paths.empty()) {
        EV_DETAIL << "没有可用的备选路径" << endl;
        return false;
    }


    EV_INFO << "链路断裂时调用TOPSIS方法评估" << paths.size() << "条路径" << endl;

    int bestPathIndex = -1;
    bool useExpandedTopsis = true; 

    if (useExpandedTopsis) {
        bestPathIndex = findBestPathIndexUsingTOPSIS(paths);
    } else {
        bestPathIndex = 0;
        for (size_t i = 1; i < paths.size(); i++) {
            if (paths[i].hopCount < paths[bestPathIndex].hopCount) {
                bestPathIndex = i;
            }
        }
    }

    if (bestPathIndex >= 0) {
        const auto& bestPath = paths[bestPathIndex];

        EV_INFO << "选择最佳路径 #" << bestPathIndex
                << ": 下一跳=" << bestPath.nextHop
                << ", 跳数=" << bestPath.hopCount
                << ", 信任值=" << bestPath.pathTrust
                << ", 最小能量=" << bestPath.pathMinEnergy
                << ", 平均能量=" << bestPath.pathAvgEnergy << endl;


        route->setNextHop(bestPath.nextHop);
        route->setMetric(bestPath.hopCount);
        routeData->removePath(bestPath.nextHop);
        routeData->setDestSeqNum(routeData->getDestSeqNum());
        numPathSwitches++;
        emit(numPathSwitchesSignal, numPathSwitches);

        return true;
    }

    return false;  
}

double Aodv::calculatePathScore(const AodvRouteData::PathInfo& path)
{
    double trustWeight = w1;     
    double energyWeight = w2;    
    double hopCountWeight = w3;  

    // 能量评分 - 最小能量和平均能量的综合考虑
    double energyScore = 0.7 * path.pathMinEnergy + 0.3 * path.pathAvgEnergy;

    // 跳数评分 - 反比于跳数，跳数越少分数越高
    double hopCountScore = 10.0 / (path.hopCount + 1);  // 加1避免除以0

   
}

// 新增方法：使用TOPSIS找出最佳路径索引
int Aodv::findBestPathIndexUsingTOPSIS(const std::vector<AodvRouteData::PathInfo>& paths) {
    // 增加TOPSIS使用计数
    numTopsisUsed++;
    emit(numTopsisUsedSignal, numTopsisUsed);

    // 即使只有一条路径也记录使用TOPSIS
    if (paths.size() <= 1) {
        EV_DETAIL << "只有" << paths.size() << "条路径，TOPSIS评估结果直接返回0" << endl;
        return paths.empty() ? -1 : 0;  // 如果为空返回-1，否则返回第一条路径
    }

    EV_DETAIL << "使用改进的TOPSIS方法评估" << paths.size() << "条路径" << endl;


    double currentDeathRatio = deadNeighborRatio;

    double networkInstabilityFactor = std::min(1.0, currentDeathRatio / highDeathRatioThreshold * 1.5);


    EV_INFO << "当前网络状态: 死亡率=" << currentDeathRatio
            << ", 不稳定因子=" << networkInstabilityFactor
            << ", 链路变化率=" << (numPathSwitches / (simTime().dbl() + 1.0))
            << endl;
     // 使用成员变量中定义的权重
    double trustWeight = w1;     
    double energyWeight = w2;    
    double hopCountWeight = w3;  

    // 步骤1：构建决策矩阵
    // 行：路径，列：三个指标(信任、能量、跳数)
    std::vector<std::vector<double>> matrix(paths.size(), std::vector<double>(3, 0.0));

    for (size_t i = 0; i < paths.size(); i++) {
        matrix[i][0] = calculateCompositeTrust(paths[i].nextHop);;  // 信任值指标
        matrix[i][1] = 0.7 * paths[i].pathMinEnergy + 0.3 * paths[i].pathAvgEnergy;  // 能量指标
        matrix[i][2] = 10.0 / (paths[i].hopCount + 1);  // 跳数指标(转换为对路径的正向贡献)
    }

    // 步骤2：归一化决策矩阵
    std::vector<std::vector<double>> normalizedMatrix(paths.size(), std::vector<double>(3, 0.0));
    std::vector<double> columnNorms(3, 0.0);

    // 计算每列的向量范数
    for (size_t j = 0; j < 3; j++) {
        double sumSquares = 0.0;
        for (size_t i = 0; i < paths.size(); i++) {
            sumSquares += matrix[i][j] * matrix[i][j];
        }
        columnNorms[j] = sqrt(sumSquares);
    }

    // 归一化
    for (size_t i = 0; i < paths.size(); i++) {
        for (size_t j = 0; j < 3; j++) {
            if (columnNorms[j] > 0.0001) {
                normalizedMatrix[i][j] = matrix[i][j] / columnNorms[j];
            } else {
                normalizedMatrix[i][j] = 0;
            }
        }
    }

    // 步骤3：计算熵值和权重
    std::vector<double> entropy(3, 0.0);
    std::vector<double> diversityDegree(3, 0.0);
    std::vector<double> entropyWeights(3, 0.0);

    // 计算各指标的熵值
    double k = 1.0 / log(paths.size());

    for (size_t j = 0; j < 3; j++) {
        double sum = 0.0;
        for (size_t i = 0; i < paths.size(); i++) {
            // 计算该路径在该指标上的比例
            double sum_col = 0.0;
            for (size_t r = 0; r < paths.size(); r++) {
                sum_col += normalizedMatrix[r][j];
            }

            double p_ij = 0.0;
            if (sum_col > 0.0001) {
                p_ij = normalizedMatrix[i][j] / sum_col;
            }

            // 累加熵值计算项
            if (p_ij > 0.0001) {
                sum -= p_ij * log(p_ij);
            }
        }

        entropy[j] = k * sum;
        diversityDegree[j] = 1.0 - entropy[j];
    }

    // 计算权重
    double sumDiversity = 0.0;
    for (size_t j = 0; j < 3; j++) {
        sumDiversity += diversityDegree[j];
    }

    if (sumDiversity > 0.0001) {
        for (size_t j = 0; j < 3; j++) {
            entropyWeights[j] = diversityDegree[j] / sumDiversity;
        }
    } else {
        // 如果所有指标差异度都很小，使用均等权重
        entropyWeights[0] = entropyWeights[1] = entropyWeights[2] = 1.0/3;
    }

    // 融合权重：主观权重50% + 客观权重50%（核心修改点）
    std::vector<double> combinedWeights(3, 0.0);
    const double SUBJECTIVE_RATIO = 0.5;  // 主观权重占比
    const double OBJECTIVE_RATIO = 0.5;  // 客观权重占比
    for (size_t j = 0; j < 3; j++) {
        combinedWeights[j] = (subjectiveWeights[j] * SUBJECTIVE_RATIO) + (objectiveWeights[j] * OBJECTIVE_RATIO);
    }

    // 步骤4：计算加权标准化决策矩阵
    std::vector<std::vector<double>> weightedMatrix(paths.size(), std::vector<double>(3, 0.0));

    for (size_t i = 0; i < paths.size(); i++) {
        for (size_t j = 0; j < 3; j++) {
            weightedMatrix[i][j] = normalizedMatrix[i][j] *  combinedWeights[j];
        }
    }

    // 步骤5：确定理想解和负理想解
    std::vector<double> idealSolution(3, 0.0);
    std::vector<double> negativeIdealSolution(3, 0.0);

    for (size_t j = 0; j < 3; j++) {
        double maxVal = weightedMatrix[0][j];
        double minVal = weightedMatrix[0][j];

        for (size_t i = 1; i < paths.size(); i++) {
            if (weightedMatrix[i][j] > maxVal) {
                maxVal = weightedMatrix[i][j];
            }
            if (weightedMatrix[i][j] < minVal) {
                minVal = weightedMatrix[i][j];
            }
        }

        idealSolution[j] = maxVal;
        negativeIdealSolution[j] = minVal;
    }

    // 步骤6：计算与理想解和负理想解的距离
    std::vector<double> positiveDistances(paths.size(), 0.0);
    std::vector<double> negativeDistances(paths.size(), 0.0);

    for (size_t i = 0; i < paths.size(); i++) {
        double posSum = 0.0;
        double negSum = 0.0;

        for (size_t j = 0; j < 3; j++) {
            double posDiff = weightedMatrix[i][j] - idealSolution[j];
            double negDiff = weightedMatrix[i][j] - negativeIdealSolution[j];

            posSum += posDiff * posDiff;
            negSum += negDiff * negDiff;
        }

        positiveDistances[i] = sqrt(posSum);
        negativeDistances[i] = sqrt(negSum);
    }

    // 步骤7：计算相对接近度
    std::vector<double> relativeCloseness(paths.size(), 0.0);
    std::vector<double> probabilities(paths.size(), 0.0);
    double sumCloseness = 0.0;

    for (size_t i = 0; i < paths.size(); i++) {
        // 计算相对接近度
        if (positiveDistances[i] + negativeDistances[i] > 0.0001) {
            relativeCloseness[i] = negativeDistances[i] / (positiveDistances[i] + negativeDistances[i]);
        } else {
            relativeCloseness[i] = 0.0;
        }
        sumCloseness += relativeCloseness[i];

        EV_DETAIL << "TOPSIS评分: 路径" << i << ", 下一跳=" << paths[i].nextHop
                  << ", 接近度=" << relativeCloseness[i] << endl;
    }

    // 计算路径质量的标准差，用于自适应调整偏向因子
    double meanCloseness = sumCloseness / paths.size();
    double varianceSum = 0.0;
    for (size_t i = 0; i < paths.size(); i++) {
        varianceSum += (relativeCloseness[i] - meanCloseness) * (relativeCloseness[i] - meanCloseness);
    }
    double stdDev = sqrt(varianceSum / paths.size());

    // 根据标准差调整概率偏向因子
    double adjustedBias = probabilityBias;
    if (stdDev < 0.1) {  // 路径质量接近时增大偏向因子
        adjustedBias = probabilityBias * 1.5;  // 放大差异
        EV_DETAIL << "路径质量接近(标准差=" << stdDev << ")，增大偏向因子为" << adjustedBias << endl;
    }

    // 记录熵权
    EV_DETAIL << "TOPSIS熵权: 信任值=" << entropyWeights[0]
              << ", 能量=" << entropyWeights[1]
              << ", 跳数=" << entropyWeights[2] << endl;

    // 计算选择概率
    if (useProbabilisticSelection) {
        L3Address dest;
        // 确保我们能获取到目的地址
        if (!paths.empty()) {
            // 直接使用路径的目的地址，不尝试从nextHop获取
            dest = paths[0].nextHop;
        }

        // 计算概率，考虑历史选择
        for (size_t i = 0; i < paths.size(); i++) {
            // 如果是上次选择的路径，应用惩罚因子
            double historyFactor = 1.0;
            if (!dest.isUnspecified() &&
                lastSelectedPath.find(dest) != lastSelectedPath.end() &&
                lastSelectedPath[dest] == paths[i].nextHop) {
                historyFactor = repeatPathPenalty;
                EV_DETAIL << "路径 " << i << " 是上次选择的路径，应用惩罚因子 " << repeatPathPenalty << endl;
            }

            probabilities[i] = historyFactor * pow(relativeCloseness[i] / sumCloseness, adjustedBias);
        }

        // 归一化概率
        double probSum = 0.0;
        for (double p : probabilities) {
            probSum += p;
        }
        for (double& p : probabilities) {
            p /= probSum;
        }

        // 打印最终概率
        for (size_t i = 0; i < paths.size(); i++) {
            EV_DETAIL << "路径 " << i << " 选择概率: " << probabilities[i] << endl;
        }

        // 基于概率选择路径
        double random = uniform(0, 1);
        double cumulative = 0.0;
        for (size_t i = 0; i < probabilities.size(); i++) {
            cumulative += probabilities[i];
            if (random <= cumulative) {
                // 记录本次选择
                if (!dest.isUnspecified()) {
                    lastSelectedPath[dest] = paths[i].nextHop;
                }
                return i;
            }
        }

        // 默认选最后一条路径
        if (!dest.isUnspecified()) {
            lastSelectedPath[dest] = paths[paths.size() - 1].nextHop;
        }
        return probabilities.size() - 1;
    } else {
        // 如果不使用概率选择，返回接近度最大的路径
        int bestPathIndex = 0;
        double maxCloseness = relativeCloseness[0];
        for (size_t i = 1; i < paths.size(); i++) {
            if (relativeCloseness[i] > maxCloseness) {
                maxCloseness = relativeCloseness[i];
                bestPathIndex = i;
            }
        }

        // 记录本次选择
        L3Address dest;
        if (!paths.empty()) {
            // 直接使用路径的目的地址，不尝试从nextHop获取
            dest = paths[0].nextHop;
        }

        if (!dest.isUnspecified()) {
            lastSelectedPath[dest] = paths[bestPathIndex].nextHop;
        }
        return bestPathIndex;
    }
}

void Aodv::updateRoutingTableWithMultiplePaths(IRoute *route, const L3Address& nextHop, unsigned int hopCount,
                                            const L3Address& lastHop, bool hasValidDestNum, unsigned int destseqNum,
                                            bool isActive, simtime_t lifeTime, double pathTrust,
                                            double pathMinEnergy, double pathAvgEnergy, int energyNodeCount)
{
    EV_DETAIL << "更新带有多路径支持的路由表: " << route << endl;

    AodvRouteData *routingData = check_and_cast<AodvRouteData *>(route->getProtocolData());
    ASSERT(routingData != nullptr);

    // 获取现有路径列表
    std::vector<AodvRouteData::PathInfo> existingPaths = routingData->getPaths();

    // 创建新路径信息
    AodvRouteData::PathInfo newPath;
    newPath.nextHop = nextHop;
    newPath.hopCount = hopCount;
    newPath.lastHop = lastHop;
    newPath.pathTrust = pathTrust;
    newPath.pathMinEnergy = pathMinEnergy;
    newPath.pathAvgEnergy = pathAvgEnergy;
    newPath.energyNodeCount = energyNodeCount;
    newPath.expiryTime = lifeTime;

    // 检查是否已存在相同nextHop的路径，如果有则更新
    bool pathExists = false;
    for (auto& path : existingPaths) {
        if (path.nextHop == nextHop) {
            path = newPath;
            pathExists = true;
            break;
        }
    }

    // 如果是新路径，添加到列表
    if (!pathExists) {
        existingPaths.push_back(newPath);
    }

    // 根据网络状态决定是否使用扩展TOPSIS
    bool useExpandedTopsis = shouldUseExtendedTOPSIS();

    // 使用TOPSIS评估最佳路径
    int bestIndex = -1;
    if (!existingPaths.empty()) {
        if (useExpandedTopsis) {
            EV_INFO << "扩展TOPSIS在更新主路径时被调用，评估" << existingPaths.size() << "条路径" << endl;
            bestIndex = findBestPathIndexUsingTOPSIS(existingPaths);
        } else {
            // 当网络状态不适合时，使用最短距离选择
            EV_INFO << "当前网络状态下不使用扩展TOPSIS，使用最短距离选择" << endl;
            bestIndex = 0;
            for (size_t i = 1; i < existingPaths.size(); i++) {
                if (existingPaths[i].hopCount < existingPaths[bestIndex].hopCount) {
                    bestIndex = i;
                }
            }
        }
    }

    // 使用最佳路径作为主路由
    if (bestIndex >= 0) {
        // 更新主路由信息
        route->setNextHop(existingPaths[bestIndex].nextHop);
        route->setMetric(existingPaths[bestIndex].hopCount);

        // 从列表中移除选中的路径，防止重复
        const auto selectedNextHop = existingPaths[bestIndex].nextHop;
        existingPaths.erase(existingPaths.begin() + bestIndex);

        // 更新路由数据
        routingData->setLifeTime(lifeTime);
        routingData->setDestSeqNum(destseqNum);
        routingData->setIsActive(isActive);
        routingData->setHasValidDestNum(hasValidDestNum);
        routingData->setAdvertisedHopCount(hopCount);

        // 清空并重新添加所有备选路径
        routingData->clearPaths();
        // 先添加主路径
        routingData->addPath(selectedNextHop, route->getMetric(), lastHop, lifeTime,
                            pathTrust, pathMinEnergy, pathAvgEnergy, energyNodeCount);

        // 添加其他备选路径
        for (const auto& path : existingPaths) {
            if (path.nextHop != selectedNextHop) {  // 确保不重复添加主路径
                routingData->addPath(path.nextHop, path.hopCount, path.lastHop, path.expiryTime,
                                    path.pathTrust, path.pathMinEnergy, path.pathAvgEnergy, path.energyNodeCount);
            }
        }
    }

    // 安排过期路由的清理
    scheduleExpungeRoutes();
}

void Aodv::addAlternatePath(IRoute *route, const L3Address& nextHop, unsigned int hopCount,
                         const L3Address& lastHop, simtime_t lifeTime, double pathTrust,
                         double pathMinEnergy, double pathAvgEnergy, int energyNodeCount) {
    if (!route)
        return;

    // 获取路由数据
    AodvRouteData *routeData = check_and_cast<AodvRouteData *>(route->getProtocolData());

    // 构建新路径记录
    std::vector<L3Address> pathNodes;
    pathNodes.push_back(getSelfIPAddress());   // 添加自身
    pathNodes.push_back(nextHop);              // 添加下一跳
    if (lastHop != L3Address()) {              // 如果有最后一跳信息
        pathNodes.push_back(lastHop);
    }

    PathRecord newPath;
    newPath.nodes = pathNodes;
    newPath.lastUsed = simTime();

    // 检查路径重叠度
    bool excessiveOverlap = hasExcessiveOverlap(route->getDestinationAsGeneric(), nextHop, newPath);

    if (excessiveOverlap) {
        EV_DETAIL << "拒绝添加新路径到 " << route->getDestinationAsGeneric()
                 << " 通过 " << nextHop
                 << "：与现有路径重叠度过高" << endl;
        return;
    }

    // 更新路径记录
    updatePathRecord(route->getDestinationAsGeneric(), nextHop, pathNodes);

    // 准备评估的路径列表（包括当前主路径）
    std::vector<AodvRouteData::PathInfo> allPaths = routeData->getPaths();

    // 添加主路径信息
    AodvRouteData::PathInfo mainPath;
    mainPath.nextHop = route->getNextHopAsGeneric();
    mainPath.hopCount = route->getMetric();
    // 尝试获取主路径的更多信息
    for (const auto& path : allPaths) {
        if (path.nextHop == mainPath.nextHop) {
            mainPath = path;
            break;
        }
    }

    // 确保主路径信息完整
    if (mainPath.expiryTime == SIMTIME_ZERO) {
        mainPath.expiryTime = lifeTime;  // 使用当前生命周期
    }

    // 添加新路径
    AodvRouteData::PathInfo newPathInfo;
    newPathInfo.nextHop = nextHop;
    newPathInfo.hopCount = hopCount;
    newPathInfo.lastHop = lastHop;
    newPathInfo.pathTrust = pathTrust;
    newPathInfo.pathMinEnergy = pathMinEnergy;
    newPathInfo.pathAvgEnergy = pathAvgEnergy;
    newPathInfo.energyNodeCount = energyNodeCount;
    newPathInfo.expiryTime = lifeTime;

    // 确保主路径也在评估列表中
    bool mainPathIncluded = false;
    for (const auto& path : allPaths) {
        if (path.nextHop == mainPath.nextHop) {
            mainPathIncluded = true;
            break;
        }
    }

    if (!mainPathIncluded) {
        allPaths.push_back(mainPath);
    }

    // 检查新路径是否已在路径列表中
    bool newPathExists = false;
    for (auto& path : allPaths) {
        if (path.nextHop == nextHop) {
            // 更新已存在的路径信息
            path = newPathInfo;
            newPathExists = true;
            break;
        }
    }

    // 如果是全新的路径，添加到评估列表
    if (!newPathExists) {
        allPaths.push_back(newPathInfo);
    }

    // 使用TOPSIS评估所有路径
    EV_INFO << "TOPSIS在添加备选路径时被调用，评估" << allPaths.size() << "条路径" << endl;
    int bestIndex = findBestPathIndexUsingTOPSIS(allPaths);

    // 检查是否需要切换主路径
    bool shouldSwitchMainPath = false;
    L3Address newMainRouteNextHop;

    if (bestIndex >= 0) {
        newMainRouteNextHop = allPaths[bestIndex].nextHop;
        shouldSwitchMainPath = (newMainRouteNextHop != route->getNextHopAsGeneric());

        if (shouldSwitchMainPath) {
            EV_INFO << "发现更优路径，从 " << route->getNextHopAsGeneric()
                  << " 切换到 " << newMainRouteNextHop << endl;

            // 更新主路径
            route->setNextHop(newMainRouteNextHop);
            route->setMetric(allPaths[bestIndex].hopCount);

            // 更新统计信息
            numPathSwitches++;
            emit(numPathSwitchesSignal, numPathSwitches);
        }
    }

    // 清空并重建备选路径列表
    routeData->clearPaths();

    // 添加所有路径，除了当前的主路径
    for (const auto& path : allPaths) {
        if (path.nextHop != route->getNextHopAsGeneric()) {
            routeData->addPath(path.nextHop, path.hopCount, path.lastHop,
                              path.expiryTime, path.pathTrust,
                              path.pathMinEnergy, path.pathAvgEnergy,
                              path.energyNodeCount);
        } else {
            // 也将主路径添加到路由数据中
            routeData->addPath(path.nextHop, path.hopCount, path.lastHop,
                              path.expiryTime, path.pathTrust,
                              path.pathMinEnergy, path.pathAvgEnergy,
                              path.energyNodeCount);
        }
    }

    // 更新多路径数量统计
    numMultiPaths = routeData->getPathCount();
    emit(numMultiPathsSignal, numMultiPaths);

    EV_DETAIL << "路径更新完成，当前主路径为 " << route->getNextHopAsGeneric()
             << "，共有 " << numMultiPaths << " 条路径" << endl;
}

void Aodv::updateRreqEnergy(int packetBytes)
{
    double energy = rreqEnergyPerByte * packetBytes;
    totalRreqEnergy += energy;
    totalControlMsgEnergy += energy;

    emit(rreqEnergySignal, energy);
    emit(controlMsgEnergySignal, totalControlMsgEnergy);
    //更新节点剩余能量
    updateResidualEnergy(energy);

    EV_DETAIL << "RREQ能耗: " << energy << " mJ (包大小: " << packetBytes << " 字节)" << endl;
}

void Aodv::updateRrepEnergy(int packetBytes)
{
    double energy = rrepEnergyPerByte * packetBytes;
    totalRrepEnergy += energy;
    totalControlMsgEnergy += energy;
    //更新节点剩余能量
    updateResidualEnergy(energy);
    emit(rrepEnergySignal, energy);
    emit(controlMsgEnergySignal, totalControlMsgEnergy);

    EV_DETAIL << "RREP能耗: " << energy << " mJ (包大小: " << packetBytes << " 字节)" << endl;
}

void Aodv::updateRerrEnergy(int packetBytes)
{
    double energy = rerrEnergyPerByte * packetBytes;
    totalRerrEnergy += energy;
    totalControlMsgEnergy += energy;

    emit(rerrEnergySignal, energy);
    emit(controlMsgEnergySignal, totalControlMsgEnergy);
    //更新节点剩余能量
    updateResidualEnergy(energy);
    EV_DETAIL << "RERR能耗: " << energy << " mJ (包大小: " << packetBytes << " 字节)" << endl;
}

void Aodv::updateResidualEnergy(double energyConsumed)
{

    EV_DETAIL << "原能量为: " << residualEnergy << " mJ ";
    EV_DETAIL <<"(消耗: " << energyConsumed << " mJ)" << endl;
    residualEnergy -= energyConsumed;
    if (residualEnergy < 0)
        residualEnergy = 0;

    emit(residualEnergySignal, residualEnergy);

    EV_DETAIL << "更新剩余能量: " << residualEnergy << " mJ (消耗: " << energyConsumed << " mJ)" << endl;
}
void Aodv::updateMacEnergy()
{
    // 查找主机模块
    cModule *host = getParentModule();
    if (!host) {
        scheduleAt(simTime() + macUpdateInterval, macEnergyUpdateTimer);
        return;
    }

    // 保存上次能量值，用于计算增量
    double prevTxEnergy = macTxEnergy;
    double prevRxEnergy = macRxEnergy;
    double prevIdleEnergy = macIdleEnergy;
    double prevSleepEnergy = macSleepEnergy;
    double prevTotalEnergy = totalMacEnergy;

    // 直接从MAC模块获取能量值
    bool foundEnergy = false;

    // 查找wlan接口和MAC模块
    cModule *wlan = host->getSubmodule("wlan", 0);
    if (wlan) {
        cModule *mac = wlan->getSubmodule("mac");
        if (mac && mac->isVector()) {
            mac = wlan->getSubmodule("mac", 0);
        }

        if (mac) {
            // 尝试直接调用MAC方法(高效但依赖于MAC类)
            if (dynamic_cast<Ieee802154Mac *>(mac) != nullptr) {
                Ieee802154Mac *ieee802154Mac = static_cast<Ieee802154Mac *>(mac);
                macTxEnergy = ieee802154Mac->getTotalTxEnergy();
                macRxEnergy = ieee802154Mac->getTotalRxEnergy();
                macIdleEnergy = ieee802154Mac->getTotalIdleEnergy();
                macSleepEnergy = ieee802154Mac->getTotalSleepEnergy();
                totalMacEnergy = macTxEnergy+macRxEnergy+macIdleEnergy+macSleepEnergy ;


                foundEnergy = true;

                EV_DETAIL << "从MAC模块直接获取能量值" << endl;
            }
            // 退化方案：试图访问MAC模块的参数
            else if (mac->hasPar("totalTxEnergy") && mac->hasPar("totalRxEnergy") &&
                     mac->hasPar("totalIdleEnergy") && mac->hasPar("totalSleepEnergy") &&
                     mac->hasPar("totalEnergy")) {
                macTxEnergy = mac->par("totalTxEnergy").doubleValue();
                macRxEnergy = mac->par("totalRxEnergy").doubleValue();
                macIdleEnergy = mac->par("totalIdleEnergy").doubleValue();
                macSleepEnergy = mac->par("totalSleepEnergy").doubleValue();
                totalMacEnergy = mac->par("totalEnergy").doubleValue();
                foundEnergy = true;

                EV_DETAIL << "从MAC模块参数获取能量值" << endl;
            }
        }
    }

    // 如果找不到能量值，使用AODV模块参数
    if (!foundEnergy) {
        // 如果自己有参数，就使用自己的
        macTxEnergy = par("macTxEnergy").doubleValue();
        macRxEnergy = par("macRxEnergy").doubleValue();
        macIdleEnergy = par("macIdleEnergy").doubleValue();
        macSleepEnergy = par("macSleepEnergy").doubleValue();
        totalMacEnergy = par("macTotalEnergy").doubleValue();

        EV_WARN << "无法直接从MAC模块获取能量值，使用AODV参数中的值" << endl;
    }

    // 更新剩余能量
    double totalConsumed = totalRreqEnergy + totalRrepEnergy + totalRerrEnergy + totalMacEnergy;
    residualEnergy = initialEnergy - totalConsumed;
    if (residualEnergy < 0)
        residualEnergy = 0;

    // 发送相关信号
    emit(residualEnergySignal, residualEnergy);
    emit(macTxEnergySignal, macTxEnergy);
    emit(macRxEnergySignal, macRxEnergy);
    emit(macIdleEnergySignal, macIdleEnergy);
    emit(macSleepEnergySignal, macSleepEnergy);
    emit(totalMacEnergySignal, totalMacEnergy);

    // 打印能量信息
   EV_INFO << "主函数的代码: MAC能量更新: TX=" << macTxEnergy
            << "mJ, RX=" << macRxEnergy
            << "mJ, Idle=" << macIdleEnergy
            << "mJ, Sleep=" << macSleepEnergy
            << "mJ, 总计=" << totalMacEnergy << "mJ" << endl;

    // 计算能量增量
    double deltaTx = macTxEnergy - prevTxEnergy;
    double deltaRx = macRxEnergy - prevRxEnergy;
    double deltaIdle = macIdleEnergy - prevIdleEnergy;
    double deltaSleep = macSleepEnergy - prevSleepEnergy;
    double deltaTotal = totalMacEnergy - prevTotalEnergy;

    if (deltaTotal > 0) {
       /* EV_DETAIL << "MAC能量增量: TX=" << deltaTx
                << "mJ, RX=" << deltaRx
                << "mJ, Idle=" << deltaIdle
                << "mJ, Sleep=" << deltaSleep
                << "mJ, 总计=" << deltaTotal << "mJ" << endl;*/
    }

    // 节点状态信息
    EV_INFO << "====== 节点 " << getSelfIPAddress() << " 能量状态 ======" << endl;
    EV_INFO << "RREP能量消耗" << totalRrepEnergy << " RREQ能量消耗" << totalRreqEnergy<<"RERR能量消耗"<<totalRerrEnergy <<endl;
    EV_INFO <<"网络层的能量消耗"<<totalControlMsgEnergy <<endl;
    EV_INFO <<"网络层的能量消耗"<<totalRrepEnergy+totalRreqEnergy+totalRerrEnergy <<endl;
    EV_INFO <<"共消耗能量"<<totalConsumed<<endl;
    EV_INFO <<"mac共消耗能量"<<totalMacEnergy<<endl;
    EV_INFO << "剩余能量: " << residualEnergy << " mJ / " << initialEnergy << " mJ ("
            << (residualEnergy / initialEnergy * 100) << "%)" << endl;
   // EV_INFO << "能量阈值: " << energyThreshold << " mJ" << endl;
    //EV_INFO << "能量状态: " << (residualEnergy < energyThreshold ? "低于阈值" : "正常") << endl;
    scheduleAt(simTime() + macUpdateInterval, macEnergyUpdateTimer);
}

// 计算链路信任值
double Aodv::calculateLinkTrust(const L3Address& neighbor) {
    // 获取当前时间
    simtime_t currentTime = simTime();

    // 更新最后更新时间
    lastTrustUpdateTime[neighbor] = currentTime;

    // 计算基础信任值
    int received = packetsReceived[neighbor];
    int forwarded = packetsForwarded[neighbor];
    if (received == 0) return 0.5; /
    double forwardRatio = (double)forwarded / received;
    double importance = getForwardingImportance(neighbor);
    double trust = forwardRatio * (0.7 + 0.3 * importance) 
    trust = std::max(0.0, std::min(1.0, trust))
    return trust;
}




// 记录数据包转发情况
void Aodv::recordPacketForwarding(const L3Address& neighbor, bool wasForwarded) {
    packetsReceived[neighbor]++;
    if (wasForwarded) {
        packetsForwarded[neighbor]++;
    }
}

// 更新所有链路信任值
void Aodv::updateAllLinkTrust() {
    L3Address selfAddr = getSelfIPAddress();
    std::vector<L3Address> neighbors;

    // 获取所有邻居节点
    for (const auto& entry : nodeTrustTable[selfAddr]) {
        neighbors.push_back(entry.first);
    }

    // 检查错过的Hello包，更新间接信任记录
    checkMissedHellos();

    // 更新每个邻居的综合信任值
    for (const auto& neighbor : neighbors) {
        // 使用综合信任值计算替代仅直接信任
        double compositeTrust = calculateCompositeTrust(neighbor);

        // 注意：calculateCompositeTrust内部已经更新了信任表，这里不需要再次更新

        EV_DETAIL << "更新综合信任值: 邻居=" << neighbor
                  << ", 综合信任值=" << compositeTrust << endl;
    }

    // 打印当前所有链路信任值
    printAllLinkTrustInfo();
}

// 输出信任值信息
void Aodv::printAllLinkTrustInfo() {
    L3Address selfAddr = getSelfIPAddress();

    EV_INFO << "===== 节点 " << selfAddr << " 的链路信任值 =====" << endl;

    for (const auto& entry : nodeTrustTable[selfAddr]) {
        L3Address neighbor = entry.first;
        // 获取直接和间接信任值以便输出
        double directTrust = calculateLinkTrust(neighbor);
        double indirectTrust = calculateHelloReceptionTrust(neighbor);
        double compositeTrust = calculateCompositeTrust(neighbor);

        // 计算交互量作为直接信任权重依据
        int interactionCount = packetsReceived[neighbor];
        double directWeight;
        if (interactionCount < 10) {
            directWeight = 0.3 + (interactionCount / 10.0) * 0.3;
        } else if (interactionCount < 30) {
            directWeight = 0.6 + (interactionCount - 10) / 20.0 * 0.2;
        } else {
            directWeight = 0.8;
        }
        double indirectWeight = 1.0 - directWeight;

        EV_INFO << "  链路 " << selfAddr << "->" << neighbor
                << ": 综合信任值=" << compositeTrust
                << " (直接信任=" << directTrust
                << ", 间接信任=" << indirectTrust
                << ", 直接权重=" << directWeight
                << ", 间接权重=" << indirectWeight << ")" << endl;
    }

    EV_INFO << "=================================" << endl;
}
// 计算基于Hello接收的间接信任
double Aodv::calculateHelloReceptionTrust(const L3Address& neighbor)
{
    auto it = helloReceptionHistory.find(neighbor);
    if (it == helloReceptionHistory.end()) {
        return 1.0;  // 默认最高信任
    }

    const HelloReceptionRecord& record = it->second;

    // 如果没有历史记录，返回默认值
    if (record.recentReceptions.empty()) {
        return 1.0;
    }

    // 时间窗口大小T=3
    const int T = 3;
    
    // 确保只使用最近的T个记录
    std::deque<bool> recentT;
    for (size_t i = 0; i < std::min((size_t)T, record.recentReceptions.size()); i++) {
        recentT.push_front(record.recentReceptions[i]);
    }
    
    // 填充到T个元素
    while (recentT.size() < T) {
        recentT.push_back(true); // 假设缺失的历史记录为正常接收
    }
    
    // 衰减因子α
    const double alpha = 0.2; 
    
    // 计算公式中的分子和分母
    double numerator = 0.0;
    double denominator = 0.0;
    
    for (int t = 1; t <= T; t++) {
        // h_j(t): 1表示接收到Hello，0表示未接收
        int h_j_t = recentT[t-1] ? 1 : 0;
        
        // 权重因子: (1 - α·(T-t))
        double weight = 1.0 - alpha * (T - t);
        
        // 确保权重非负
        weight = std::max(0.0, weight);
        
        // 累加分子项
        numerator += weight * h_j_t;
        
        // 累加分母
        denominator += h_j_t;
    }
    
    // 计算信任值
    double trustValue;
    if (denominator > 0) {
        trustValue = numerator / denominator;
    } else {
        // 如果没有接收到任何Hello包，分配最小信任值
        trustValue = 0.1;
    }
    
    // 确保最小信任值
    double minTrustValue = 0.1;
    trustValue = std::max(minTrustValue, trustValue);
    
    EV_DETAIL << "计算Hello接收信任值: 邻居=" << neighbor
              << ", 信任值=" << trustValue
              << ", 接收历史=";
    
    for (int i = 0; i < T; i++) {
        EV_DETAIL << (recentT[i] ? "1" : "0") << " ";
    }
    EV_DETAIL << endl;
    
    return trustValue;
}

// 计算综合信任值
double Aodv::calculateCompositeTrust(const L3Address& neighbor)
{
    // 获取当前时间
    simtime_t currentTime = simTime();

    // 计算直接信任 - 基于转发行为
    double directTrust = calculateLinkTrust(neighbor);

    // 计算间接信任 - 基于Hello接收率
    double indirectTrust = calculateHelloReceptionTrust(neighbor);

    
    double directWeight = 0.5;
    double indirectWeight = 0.5;

    // 计算综合信任值
    double compositeTrust = directWeight * directTrust + indirectWeight * indirectTrust;

    // 应用指数衰减 - 如果上次更新时间存在
    if (lastTrustUpdateTime.find(neighbor) != lastTrustUpdateTime.end()) {
        simtime_t timeDiff = currentTime - lastTrustUpdateTime[neighbor];

        // 计算网络动态性 - 基于路径切换频率简单估计
        double networkDynamics = std::min(1.0, numPathSwitches / (simTime().dbl() + 1.0));

        // 改为指数衰减模型: e^(-λt)
        // λ是衰减率，t是时间差，根据网络动态性调整λ
        double lambda = 0.8 * (1.0 + networkDynamics);  // 基础衰减率随网络动态性增加

        // 计算指数衰减因子
        double expDecay = std::exp(-lambda * timeDiff.dbl());

        // 应用衰减
        compositeTrust *= expDecay;

        EV_DETAIL << "应用信任指数衰减: 邻居=" << neighbor
                  << ", 时间差=" << timeDiff << "s"
                  << ", 网络动态性=" << networkDynamics
                  << ", 衰减率λ=" << lambda
                  << ", 衰减因子=" << expDecay
                  << ", 衰减后综合信任值=" << compositeTrust << endl;
    }

    // 确保在合理范围内
    compositeTrust = std::max(0.1, std::min(1.0, compositeTrust));

    // 更新信任表 - 存储最终的综合信任值
    nodeTrustTable[getSelfIPAddress()][neighbor] = compositeTrust;

    EV_DETAIL << "计算综合信任值: 邻居=" << neighbor
              << ", 直接信任=" << directTrust << " (权重=" << directWeight << ")"
              << ", Hello信任=" << indirectTrust << " (权重=" << indirectWeight << ")"
              << ", 综合信任=" << compositeTrust<< endl;



    return compositeTrust;
}
double Aodv::getAdaptiveEnergyThreshold()
{
    // 根据当前节点能量和邻居能量综合计算自适应能量阈值
    // ew1: 固定阈值权重
    // ew2: 邻居能量权重

    // 基础阈值设定为固定值
    double baseThreshold = energyThreshold;

    // 获取邻居平均能量
    double neighborAvg = getNeighborAverageEnergy();

    // 计算自适应阈值 = ew1 * 固定阈值 + ew2 * 邻居平均能量的一定比例
    double adaptiveThreshold = ew1 * baseThreshold + ew2 * neighborAvg ;

    // 确保阈值不会太低，至少为基础阈值的50%
    adaptiveThreshold = std::max(adaptiveThreshold, baseThreshold * 0.5);

    // 确保阈值不会太高，最多为初始能量的80%
    adaptiveThreshold = std::min(adaptiveThreshold, initialEnergy * 0.8);

    EV_DETAIL << "计算自适应能量阈值: 基础阈值=" << baseThreshold
              << ", 邻居平均能量=" << neighborAvg
              << ", 自适应阈值=" << adaptiveThreshold << " mJ" << endl;

    return adaptiveThreshold;
}

void Aodv::updateNeighborEnergyInfo(const L3Address& neighbor, double energy)
{
    // 更新邻居节点的能量信息
    if (energy > 0) {
        neighborEnergyMap[neighbor] = energy;

        EV_DETAIL << "更新邻居 " << neighbor << " 的能量信息: " << energy << " mJ" << endl;

        // 更新邻居平均能量
        double newAvgEnergy = getNeighborAverageEnergy();

        EV_DETAIL << "更新后的邻居平均能量: " << newAvgEnergy << " mJ" << endl;

        // 记录更新时间
        lastNeighborEnergyUpdate = simTime();
    }
}

double Aodv::getNeighborAverageEnergy()
{
    // 计算所有邻居节点的平均能量
    double totalEnergy = 0.0;
    int count = 0;

    // 清理过期的能量信息（超过30秒未更新）
    simtime_t currentTime = simTime();
    std::vector<L3Address> expiredNeighbors;

    for (const auto& entry : neighborEnergyMap) {
        // 获取邻居的状态信息，检查上次听到Hello消息的时间
        auto statusIter = neighborStatusMap.find(entry.first);
        simtime_t lastHeardTime = (statusIter != neighborStatusMap.end()) ?
                                    statusIter->second.lastHeardTime : SIMTIME_ZERO;

        // 如果超过30秒未收到邻居的Hello消息，认为能量信息已过期
        if (currentTime - lastHeardTime > 30.0) {
            expiredNeighbors.push_back(entry.first);
            EV_DETAIL << "邻居 " << entry.first << " 超过30秒未更新，将移除其能量信息" << endl;
        } else {
            totalEnergy += entry.second;
            count++;
            EV_DETAIL << "使用邻居 " << entry.first << " 的能量 " << entry.second
                      << " mJ 计算平均值，上次更新时间: " << lastHeardTime << endl;
        }
    }

    // 移除过期邻居
    for (const auto& neighbor : expiredNeighbors) {
        neighborEnergyMap.erase(neighbor);
        EV_DETAIL << "移除过期邻居 " << neighbor << " 的能量信息" << endl;
    }

    // 计算平均值
    if (count > 0) {
        neighborAvgEnergy = totalEnergy / count;
        EV_INFO << "计算得到的邻居平均能量: " << neighborAvgEnergy
                << " mJ (基于 " << count << " 个邻居)" << endl;
    } else {
        // 如果没有有效邻居，使用自身能量作为参考
        neighborAvgEnergy = residualEnergy;
        EV_INFO << "没有有效邻居，使用自身能量 " << residualEnergy
                << " mJ 作为参考" << endl;
    }

    return neighborAvgEnergy;
}
// 节点死亡检测和通知
void Aodv::checkAndReportNodeDeath()
{
    // 使用AODV模块自己跟踪的剩余能量，而不是查询能量存储模块
    if (residualEnergy <= 0.01 && !nodeDeathReported) {
        EV_INFO << "节点 " << getSelfIPAddress() << " 在时间 "
                << simTime() << " 能量耗尽，宣告死亡" << endl;

        // 发出节点死亡信号
        emit(nodeDeathSignal, simTime().dbl());
        nodeDeathReported = true;

        // 增加死亡节点计数并检查是否半数节点已死亡
        deadNodeCount++;
        checkHalfNodesDead();

        // 关键修复: 清除所有路由表条目
        EV_DETAIL << "节点死亡，清除路由表..." << endl;
        for (int i = 0; i < routingTable->getNumRoutes(); i++) {
            IRoute *route = routingTable->getRoute(i);
            if (route->getSource() == this) {
                routingTable->deleteRoute(route);
                i--; // 因为删除了一个元素，需要调整索引
            }
        }




        // 停止所有AODV活动
        if (helloMsgTimer && helloMsgTimer->isScheduled())
            cancelEvent(helloMsgTimer);
        if (expungeTimer && expungeTimer->isScheduled())
            cancelEvent(expungeTimer);
        if (counterTimer && counterTimer->isScheduled())
            cancelEvent(counterTimer);
        if (rrepAckTimer && rrepAckTimer->isScheduled())
            cancelEvent(rrepAckTimer);
        if (blacklistTimer && blacklistTimer->isScheduled())
            cancelEvent(blacklistTimer);

        // 清除所有等待响应的计时器
        for (auto it = waitForRREPTimers.begin(); it != waitForRREPTimers.end(); ++it) {
            if (it->second->isScheduled())
                cancelEvent(it->second);
            delete it->second;
        }
        waitForRREPTimers.clear();
    }
}

// 检查是否达到半数节点死亡
void Aodv::checkHalfNodesDead()
{
    // 如果尚未报告半数节点死亡，且死亡节点数达到或超过总数的一半
    if (!halfNodesDeadReported && deadNodeCount >= totalNodeCount / 2) {
        halfNodesDeadTime = simTime();
        halfNodesDeadReported = true;

        // 发出半数节点死亡信号
        emit(halfNodesDeadTimeSignal, halfNodesDeadTime.dbl());

        // 只输出到日志，不写入文件
        EV_INFO << "网络半数节点已死亡，时间：" << halfNodesDeadTime
                << "，死亡节点数：" << deadNodeCount
                << "，总节点数：" << totalNodeCount << endl;

    }
}

// 计算两条路径的重叠度
double Aodv::calculatePathOverlap(const PathRecord& path1, const PathRecord& path2) {
    int overlapCount = 0;

    // 检查每个节点是否在另一条路径上
    for (const auto& node1 : path1.nodes) {
        for (const auto& node2 : path2.nodes) {
            if (node1 == node2) {
                overlapCount++;
                break;
            }
        }
    }

    // 计算重叠比例 - 使用较短路径长度作为分母
    double minLength = std::min(path1.nodes.size(), path2.nodes.size());
    if (minLength > 0) {
        return (double)overlapCount / minLength;
    } else {
        return 0.0;
    }
}

// 检查新路径是否与现有路径过度重叠
bool Aodv::hasExcessiveOverlap(const L3Address& destination, const L3Address& nextHop, const PathRecord& newPath) {
    // 如果目的地没有记录或新路径为空，则不认为有重叠
    if (pathRecords.find(destination) == pathRecords.end() || newPath.nodes.empty()) {
        return false;
    }

    // 检查与每条现有路径的重叠度
    for (const auto& existingPathEntry : pathRecords[destination]) {
        // 不与自己比较
        if (existingPathEntry.first == nextHop) {
            continue;
        }

        double overlap = calculatePathOverlap(existingPathEntry.second, newPath);
        EV_DETAIL << "路径重叠度: 目的地=" << destination
                 << ", 新路径下一跳=" << nextHop
                 << ", 已存在路径下一跳=" << existingPathEntry.first
                 << ", 重叠度=" << overlap << endl;

        if (overlap > overlapThreshold) {
            EV_DETAIL << "发现过度重叠的路径: 重叠度=" << overlap
                     << ", 超过阈值" << overlapThreshold << endl;
            return true;
        }
    }

    return false;
}

// 更新路径记录
void Aodv::updatePathRecord(const L3Address& destination, const L3Address& nextHop, const std::vector<L3Address>& path) {
    // 更新路径记录
    PathRecord& record = pathRecords[destination][nextHop];
    record.nodes = path;
    record.lastUsed = simTime();

    EV_DETAIL << "更新路径记录: 目的地=" << destination
             << ", 下一跳=" << nextHop
             << ", 路径长度=" << path.size() << endl;
}

// 记录路径使用
void Aodv::recordPathUse(const L3Address& destination, const L3Address& nextHop) {
    // 记录最后使用时间
    if (pathRecords.find(destination) != pathRecords.end() &&
        pathRecords[destination].find(nextHop) != pathRecords[destination].end()) {
        pathRecords[destination][nextHop].lastUsed = simTime();
        EV_DETAIL << "记录路径使用: 目的地=" << destination
                 << ", 下一跳=" << nextHop
                 << ", 时间=" << simTime() << endl;
    }
}

// 获取转发重要性 - 评估邻居转发的数据包重要性
double Aodv::getForwardingImportance(const L3Address& neighbor) {
    // 默认重要性中等
    double importance = 0.5;

    // 这里可以根据具体应用场景实现不同的重要性评估策略
    // 例如，基于转发的控制消息vs数据消息比例、
    // 转发的目的地多样性等因素

    // 简单实现：如果邻居是关键路径上的节点，提高重要性
    int pathCount = 0;
    for (const auto& destEntry : pathRecords) {
        for (const auto& pathEntry : destEntry.second) {
            const PathRecord& record = pathEntry.second;
            for (const auto& node : record.nodes) {
                if (node == neighbor) {
                    pathCount++;
                    break;
                }
            }
        }
    }

    // 根据该邻居出现在的路径数调整重要性
    if (pathCount > 3) {
        importance = 0.8;  // 高重要性
    } else if (pathCount > 0) {
        importance = 0.6;  // 中高重要性
    }

    forwardingImportance[neighbor] = importance;
    return importance;
}



// 根据网络状态决定是否使用扩展TOPSIS方法
bool Aodv::shouldUseExtendedTOPSIS() {
    // 当前死亡率
    double currentDeathRatio = deadNeighborRatio;

    // 根据死亡率决定是否使用扩展TOPSIS
    bool useExtendedTOPSIS;

    if (currentDeathRatio < 0.2) {  // 低死亡率，使用扩展TOPSIS
        useExtendedTOPSIS = true;
        EV_DETAIL << "低死亡率 (" << currentDeathRatio << " < 0.2), 使用扩展TOPSIS" << endl;
    } else {  // 高死亡率，仅在链路断裂时使用TOPSIS
        useExtendedTOPSIS = false;
        EV_DETAIL << "高死亡率 (" << currentDeathRatio << " > 0.2), 不使用扩展TOPSIS" << endl;
    }

    // 记录策略变化
    if (useExtendedTOPSIS != lastExtendedTOPSISDecision) {
        EV_INFO << "TOPSIS策略变更: 从"
               << (lastExtendedTOPSISDecision ? "扩展模式" : "仅链路断裂时使用")
               << " 切换到 "
               << (useExtendedTOPSIS ? "扩展模式" : "仅链路断裂时使用") << endl;

        // 发送策略变更信号
        emit(topsisStrategyChangeSignal, (long)(useExtendedTOPSIS ? 1 : 0));

        // 更新上次决定
        lastExtendedTOPSISDecision = useExtendedTOPSIS;
    }

    return useExtendedTOPSIS;
}

void Aodv::updateDeadNeighborRatio() {
    int totalNeighbors = 0;
    int deadNeighbors = 0;

    // 遍历邻居状态映射
    for (const auto& entry : neighborStatusMap) {
        totalNeighbors++;
        if (entry.second.isDead) {
            deadNeighbors++;
        }
    }

    // 计算死亡率
    double oldRatio = deadNeighborRatio;
    if (totalNeighbors > 0) {
        deadNeighborRatio = static_cast<double>(deadNeighbors) / totalNeighbors;
    } else {
        deadNeighborRatio = 0.0;  // 没有邻居时，默认死亡率为0
    }

    // 发送死亡邻居比率信号
    emit(deadNeighborRatioSignal, deadNeighborRatio);

    // 当死亡率发生显著变化时记录日志
    if (fabs(deadNeighborRatio - oldRatio) > 0.05) {
        EV_INFO << "死亡邻居比率更新: " << oldRatio << " -> " << deadNeighborRatio
                << " (死亡: " << deadNeighbors << "/" << totalNeighbors << ")" << endl;
    }
}

void Aodv::handleNeighborTimeout(cMessage *msg) {
    // 从消息名称中提取邻居地址（格式："neighborTimeout_192.168.1.1"）
    std::string msgName = msg->getName();
    size_t pos = msgName.find('_');
    if (pos != std::string::npos) {
        std::string addrStr = msgName.substr(pos+1);
        L3Address neighborAddr;
        neighborAddr.tryParse(addrStr.c_str());

        EV_INFO << "邻居 " << neighborAddr << " 超时，标记为死亡" << endl;

        // 更新邻居状态
        auto it = neighborStatusMap.find(neighborAddr);
        if (it != neighborStatusMap.end()) {
            it->second.isDead = true;
            it->second.lastHeardTime = simTime();  // 记录死亡时间

            // 更新死亡邻居比率
            updateDeadNeighborRatio();
        }
    }

    delete msg;
}

void Aodv::checkNeighborTimeouts() {
    simtime_t currentTime = simTime();

    // 遍历所有邻居
    for (auto& entry : neighborStatusMap) {
        const L3Address& neighborAddr = entry.first;
        NeighborStatus& status = entry.second;

        // 检查是否应该收到Hello但没收到
        if (!status.isDead &&
            currentTime - status.lastHeardTime > helloInterval) {

            // 添加在现有处理之前
            // 记录未收到Hello
            auto it = helloReceptionHistory.find(neighborAddr);
            if (it != helloReceptionHistory.end()) {
                HelloReceptionRecord& record = it->second;

                // 标记为未收到Hello
                record.recentReceptions.push_front(false);

                // 保持队列大小
                if (record.recentReceptions.size() > helloHistorySize) {
                    record.recentReceptions.pop_back();
                }

                EV_DETAIL << "记录未收到邻居 " << neighborAddr << " 的Hello包" << endl;
            }
        }
        // 如果邻居尚未标记为死亡，且超过了允许的无消息时间
        if (!status.isDead && (currentTime - status.lastHeardTime > allowedHelloLoss * helloInterval)) {
            EV_INFO << "邻居 " << neighborAddr << " 长时间未通信，触发超时检查" << endl;

            // 创建超时消息，使用特殊命名格式保存地址信息
            std::string msgName = "neighborTimeout_" + neighborAddr.str();
            cMessage *timeoutMsg = new cMessage(msgName.c_str());

            // 直接处理超时，避免额外的消息调度
            handleNeighborTimeout(timeoutMsg);
        }
    }

    // 安排下一次检查
    scheduleAt(currentTime + helloInterval, neighborTimeoutMsg);
}

// 检查并更新错过的Hello包
void Aodv::checkMissedHellos()
{
    simtime_t currentTime = simTime();

    for (auto& entry : helloReceptionHistory) {
        const L3Address& neighbor = entry.first;
        HelloReceptionRecord& record = entry.second;

        // 如果上次Hello接收时间超过了Hello间隔，标记为未接收
        if (currentTime - record.lastHelloTime > helloInterval) {
            // 将未接收的Hello包添加到记录中
            record.recentReceptions.push_front(false);

            // 更新最后接收时间为当前时间
            record.lastHelloTime = currentTime;

            // 保持队列大小
            if (record.recentReceptions.size() > helloHistorySize) {
                record.recentReceptions.pop_back();
            }

            EV_DETAIL << "未收到来自邻居 " << neighbor << " 的Hello包，更新间接信任值" << endl;
        }
    }
}

} // namespace aodv
} // namespace inet


