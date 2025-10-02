//
// Copyright (C) 2014 OpenSim Ltd.
//
// SPDX-License-Identifier: LGPL-3.0-or-later
//

import inet.common.INETDefs;
import inet.common.packet.chunk.Chunk;
import inet.common.packet.Packet;
import inet.networklayer.common.L3Address;

namespace inet::aodv;

enum AodvControlPacketType
{
    RREQ = 1;
    RREP = 2;
    RERR = 3;
    RREPACK = 4;
    RREQ_IPv6 = 16;
    RREP_IPv6 = 17;
    RERR_IPv6 = 18;
    RREPACK_IPv6 = 19;
};

//
// Base packet for AODV Control Packets
//
class AodvControlPacket extends FieldsChunk
{
    AodvControlPacketType packetType = static_cast<AodvControlPacketType>(-1);       // packet type, stored in one byte
}

//
// Represents an AODV Route Request
//
class Rreq extends AodvControlPacket
{
   // chunkLength = B(24) 或 B(48)
    // packetType = RREQ 或 RREQ_IPv6
    bool joinFlag;    // 加入标志;为多播预留
    bool repairFlag;    // 修复标志;为多播预留
    bool gratuitousRREPFlag;    // 免费RREP标志;指示是否应该单播一个免费RREP到目标IP地址字段中指定的节点
    bool destOnlyFlag;    // 仅目标标志;指示只有目标可以响应此RREQ
    bool unknownSeqNumFlag;    // 未知序列号;指示目标序列号未知
    uint16_t reserved = 0;    // 发送时为0;接收时忽略
    unsigned int hopCount;    // 从发起者IP地址到处理请求的节点的跳数
    unsigned int broadcostHopCount;//AOMDV:广播跳数，用于确保路径无环
    uint32_t rreqId;    // 与发起节点的IP地址一起唯一标识特定RREQ的序列号
    L3Address destAddr;    // 需要路由的目标IP地址
    uint32_t destSeqNum;    // 发起者在过去收到的目标的最新序列号
    L3Address originatorAddr;    // 发起路由请求的节点的IP地址
    L3Address firstHopAddr;//AOMDV:第一跳节点IP地址，用于确保路径链路不相交
    uint32_t originatorSeqNum;    // 用于指向路由请求发起者的路由条目的当前序列号
    double pathTrust=1.0; 
    double pathMinEnergy = 0.0;    // 路径中最小剩余能量
    double pathAvgEnergy = 0.0;    // 路径平均剩余能量
    int energyNodeCount = 1;       // 参与能量计算的节点数量
}

//
// Represents an AODV Route Reply
//
class Rrep extends AodvControlPacket
{
    // chunkLength = B(20) or B(44)
    // packetType = RREP or RREP_IPv6
    bool repairFlag;    // 修复标志；用于多播
    bool ackRequiredFlag;    // 需要确认
    uint16_t reserved = 0;    // 发送时为0；接受时忽略
    unsigned int prefixSize;   // 如果非零,5位前缀大小指定指示的下一跳可用于与请求目标具有相同路由前缀(由前缀大小定义)的任何节点
    unsigned int hopCount;     // 从发起者IP地址到目标IP地址的跳数。对于多播路由请求,这表示到发送RREP的多播树成员的跳数
    unsigned int broadcostHopCount;//AOMDV 广播跳数
    L3Address destAddr;    //  提供路由的目标IP地址
    uint32_t destSeqNum;    // 与路由相关的目标序列号
    L3Address originatorAddr;    // 发起RREQ(为其提供路由)的节点的IP地址
    L3Address firstHopAddr;//AOMDV：第一条节点IP地址
    simtime_t lifeTime;     //  接收RREP的节点认为路由有效的时间(毫秒)
    double pathTrust=1.0; 
    double pathMinEnergy = 0.0;    // 路径中最小剩余能量
    double pathAvgEnergy = 0.0;    // 路径平均剩余能量
    int energyNodeCount = 1;       // 参与能量计算的节点数量
}

//
// 辅助结构,用于表示RERR消息中的(L3Address, 序列号)对
//
struct UnreachableNode
{
    @packetData;
    L3Address addr;    // 由于链路断开而变得不可达的目标的IP地址
    uint32_t seqNum;    // 前一个不可达目标IP地址字段中列出的目标的路由表条目中的序列号
};

//
// Represents an AODV Route Error
//
class Rerr extends AodvControlPacket
{
    // chunkLength = B(4 + N * (4+4)) or B(4 + N * (4+16))
    // packetType = RERR or RERR_IPv6
    bool noDeleteFlag;   // 不删除标志;当节点已执行链路的本地修复时设置,上游节点不应删除路由
    uint16_t reserved = 0;// 发送时为0;接收时忽略
    UnreachableNode unreachableNodes[];   // 消息中包含的不可达目标;必须至少有1个
}

//
// 表示AODV路由回复确认
//
class RrepAck extends AodvControlPacket
{
    chunkLength = B(2);
   // packetType = RREPACK 或 RREPACK_IPv6
    uint8_t reserved = 0;
}

//
// 表示Aodv模块中路由回复数据包的内部定时器
//
message WaitForRrep
{
    L3Address destAddr;
    unsigned int lastTTL;
    bool fromInvalidEntry;
}

//
//表示延迟发送的定时器
//
message PacketHolderMessage
{
    Packet *ownedPacket @owned;
}
