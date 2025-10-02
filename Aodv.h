//
// Copyright (C) 2014 OpenSim Ltd.
//
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#ifndef __INET_AODV_H
#define __INET_AODV_H

#include <map>
#include <deque>

#include "inet/common/ModuleRefByPar.h"
#include "inet/networklayer/contract/IInterfaceTable.h"
#include "inet/networklayer/contract/IL3AddressType.h"
#include "inet/networklayer/contract/INetfilter.h"
#include "inet/networklayer/contract/IRoutingTable.h"
#include "inet/routing/aodv/AodvControlPackets_m.h"
#include "inet/routing/aodv/AodvRouteData.h"
#include "inet/routing/base/RoutingProtocolBase.h"
#include "inet/transportlayer/contract/udp/UdpSocket.h"
#include "inet/transportlayer/udp/UdpHeader_m.h"

namespace inet {
namespace aodv {

/*
 * 这个类实现了AODV路由协议以及
 * IP层中该协议所需的Netfilter钩子。
 */

class INET_API Aodv : public RoutingProtocolBase, public NetfilterBase::HookBase, public UdpSocket::ICallback, public cListener
{
  protected:
    /*
        * 它为网络中的任意RREQ消息实现了一个唯一标识符
        * 请参见: rreqsArrivalTime。
        */
    class INET_API RreqIdentifier {
      public:
        L3Address originatorAddr;
        unsigned int rreqID;
        RreqIdentifier(const L3Address& originatorAddr, unsigned int rreqID) : originatorAddr(originatorAddr), rreqID(rreqID) {};
        bool operator==(const RreqIdentifier& other) const
        {
            return this->originatorAddr == other.originatorAddr && this->rreqID == other.rreqID;
        }
    };

    class INET_API RreqIdentifierCompare {
      public:
        bool operator()(const RreqIdentifier& lhs, const RreqIdentifier& rhs) const
        {
            if (lhs.originatorAddr < rhs.originatorAddr)
                return true;
            else if (lhs.originatorAddr > rhs.originatorAddr)
                return false;
            else
                return lhs.rreqID < rhs.rreqID;
        }
    };

    // 上下文
    const IL3AddressType *addressType = nullptr; // 用于支持IPv4和IPv6地址

    // 环境
    cModule *host = nullptr;
    ModuleRefByPar<IRoutingTable> routingTable;
    ModuleRefByPar<IInterfaceTable> interfaceTable;
    ModuleRefByPar<INetfilter> networkProtocol;
    UdpSocket socket;
    bool usingIpv6 = false;

    // AODV参数:以下参数可配置,更多信息请参见NED文件。
    unsigned int rerrRatelimit = 0;
    unsigned int aodvUDPPort = 0;
    bool askGratuitousRREP = false;
    bool useHelloMessages = false;
    bool destinationOnlyFlag = false;
    simtime_t maxJitter;
    simtime_t activeRouteTimeout;
    simtime_t helloInterval;
    unsigned int netDiameter = 0;
    unsigned int rreqRetries = 0;
    unsigned int rreqRatelimit = 0;
    unsigned int timeoutBuffer = 0;
    unsigned int ttlStart = 0;
    unsigned int ttlIncrement = 0;
    unsigned int ttlThreshold = 0;
    unsigned int localAddTTL = 0;
    unsigned int allowedHelloLoss = 0;
    simtime_t nodeTraversalTime;
    cPar *jitterPar = nullptr;
    cPar *periodicJitter = nullptr;

    // 以下参数是根据上面定义的参数计算得出的
    // 更多信息请参见NED文件
    simtime_t deletePeriod;
    simtime_t myRouteTimeout;
    simtime_t blacklistTimeout;
    simtime_t netTraversalTime;
    simtime_t nextHopWait;
    simtime_t pathDiscoveryTime;

    // 状态
    unsigned int rreqId = 0; // 发送新的RREQ数据包时,rreqID从该节点使用的最后一个ID递增1
    unsigned int sequenceNum = 0; // 它有助于防止路由中的循环(RFC 3561 6.1 p11.)
    std::map<L3Address, WaitForRrep *> waitForRREPTimers; // 路由回复的超时
    std::map<RreqIdentifier, simtime_t, RreqIdentifierCompare> rreqsArrivalTime; // 将RREQ ID映射到其到达时间
    L3Address failedNextHop; // 未能向我们发送RREP-ACK的目的地的下一跳
    std::map<L3Address, simtime_t> blacklist; // 我们不接受来自黑名单节点的RREQ
    unsigned int rerrCount = 0; // 最后一秒内发起的RRER数量
    unsigned int rreqCount = 0; // 最后一次内发起的RREQ的数量
    simtime_t lastBroadcastTime; // 上次广播任何控制包的时间
    std::map<L3Address, unsigned int> addressToRreqRetries; // 每个地址的重新发现尝试次数



    // self messages
    cMessage *helloMsgTimer = nullptr; // 发送hello消息的定时器（仅当该功能启用时）
    cMessage *expungeTimer = nullptr; // 清理路由表的定时器
    cMessage *counterTimer = nullptr; // 每秒将rrerCount=rrerCount=0的定时器
    cMessage *rrepAckTimer = nullptr; // 等待RREP-ACKs的定时器（RREP-ACK）
    cMessage *blacklistTimer = nullptr; // 清理黑名单的定时器

    // lifecycle
    simtime_t rebootTime; // 节点上次重启的时间

    // internal
    std::multimap<L3Address, Packet *> targetAddressToDelayedPackets; // 我们没有路由的数据报队列

    // 添加信号声明
    static simsignal_t numRouteRequestsSignal;
    static simsignal_t numRouteRepliesSignal;
    static simsignal_t numRouteErrorsSignal;
    static simsignal_t numAodvContorlPacketalSignal;
    static simsignal_t numTopsisUsedSignal;  // 添加TOPSIS使用次数信号
    static simsignal_t numPathSwitchAttemptsSignal; // 添加尝试切换路径次数信号

    //增加hello包的发送情况
    static simsignal_t helloSignal;

    // 保留计数器
    int numRouteRequests = 0;
    int numRouteReplies = 0;
    int numRouteErrors = 0;
    int numAodvContorlPackets = 0 ;

    int numhellos = 0;

    //添加AOMDV相关的成员变量
    unsigned int maxPaths = 3;//  每个目的地最大保存的路径数
    unsigned int broadcastHopCount = 0;//  广播跳数计数器

    // AOMDV统计信息
    static simsignal_t numPathSwitchesSignal;  // 路径切换次数信号
    static simsignal_t numMultiPathsSignal;    // 多路径数量信号
    int numPathSwitches = 0;    // 路径切换次数
    int numMultiPaths = 0;      // 多路径数量
    int numTopsisUsed = 0;      // TOPSIS方法使用次数
    int numPathSwitchAttempts = 0; // 尝试切换路径的次数

    // 添加AODV控制消息能耗相关的成员变量
    double rreqEnergyPerByte = 0;    // 每字节RREQ消息的能耗 (mJ/byte)
    double rrepEnergyPerByte = 0;    // 每字节RREP消息的能耗 (mJ/byte)
    double rerrEnergyPerByte = 0;    // 每字节RERR消息的能耗 (mJ/byte)

        // 能耗统计
        double totalRreqEnergy = 0;      // RREQ消息总能耗 (mJ)
        double totalRrepEnergy = 0;      // RREP消息总能耗 (mJ)
        double totalRerrEnergy = 0;      // RERR消息总能耗 (mJ)
        double totalControlMsgEnergy = 0; // 控制消息总能耗 (mJ)

        // 能耗信号
        static simsignal_t rreqEnergySignal;
        static simsignal_t rrepEnergySignal;
        static simsignal_t rerrEnergySignal;
        static simsignal_t controlMsgEnergySignal;
        //基于能量
        static simsignal_t residualEnergySignal;
        static simsignal_t macTxEnergySignal;
        static simsignal_t macRxEnergySignal;
        static simsignal_t macIdleEnergySignal;
        static simsignal_t macSleepEnergySignal;
        static simsignal_t totalMacEnergySignal;
        //相关能量参数
        double initialEnergy = 0.0;          // 初始能量
        double residualEnergy = 0.0;         // 剩余能量
        double energyThreshold = 0.0;        // 能量阈值，低于此值的节点不参与路由

        // MAC层能量相关
         cMessage *macEnergyUpdateTimer = nullptr;  // MAC能量更新定时器
         double macUpdateInterval = 1.0;            // MAC能量更新间隔(秒)
         double macTxEnergy = 0.0;                  // MAC发送能耗
         double macRxEnergy = 0.0;                  // MAC接收能耗
         double macIdleEnergy = 0.0;                // MAC空闲能耗
         double macSleepEnergy = 0.0;               // MAC睡眠能耗
         double totalMacEnergy = 0.0;               // MAC总能耗


        // 能耗相关方法
        virtual void updateRreqEnergy(int packetBytes);
        virtual void updateRrepEnergy(int packetBytes);
        virtual void updateRerrEnergy(int packetBytes);
        //更新能量的方法

        virtual void updateResidualEnergy(double energyConsumed);
        //更新MAC能耗
        virtual void updateMacEnergy();

        // 新增能量感知路由相关成员变量
        std::map<L3Address, double> neighborEnergyMap;  // 邻居节点的能量映射
        double neighborAvgEnergy = 0.0;                 // 邻居平均能量
        simtime_t lastNeighborEnergyUpdate;             // 上次更新邻居能量的时间

        // 路径评分权重
        double w1 = 0.4;                               // 信任值权重
        double w2 = 0.4;                               // 能量权重
        double w3 = 0.2;                               // 跳数权重

        // 能量阈值权重
        double ew1 = 0.3;                              // 固定阈值权重
        double ew2 = 0.7;                              // 邻居能量权重


        // 能量评估相关方法
        double calculatePathScore(const AodvRouteData::PathInfo& path);  // 计算路径综合评分
        double getAdaptiveEnergyThreshold();                           // 计算自适应能量阈值
        void updateNeighborEnergyInfo(const L3Address& neighbor, double energy); // 更新邻居能量信息
        double getNeighborAverageEnergy();                            // 获取邻居平均能量

        //topsis
        int findBestPathIndexUsingTOPSIS(const std::vector<AodvRouteData::PathInfo>& paths);
        // 添加全局统计信号
            static simsignal_t globalRouteRequestsSignal;    // 全局RREQ统计
            static simsignal_t globalRouteRepliesSignal;     // 全局RREP统计
            static simsignal_t globalRouteErrorsSignal;      // 全局RERR统计
            static simsignal_t globalhelloSignal;      // 全局RERR统计
            static simsignal_t globalControlPacketsSignal;   // 全局控制包总数统计

        //信任相关的
        // 存储节点对其邻居的链路信任值
        std::map<L3Address, std::map<L3Address, double>> nodeTrustTable;  // 第一个是节点自己，第二个是邻居

        // 存储转发统计数据
        std::map<L3Address, int> packetsReceived;  // 从邻居收到的数据包
        std::map<L3Address, int> packetsForwarded;  // 邻居成功转发的数据包

        // 信任值更新定时器
        cMessage *trustUpdateTimer = nullptr;
        double trustUpdateInterval = 3.0;  // 更新间隔（秒）

        // 添加信任衰减相关参数
        double trustDecayFactor = 0.95;    // 信任衰减因子
        simtime_t trustWindowSize = 10.0;  // 信任评估时间窗口
        std::map<L3Address, simtime_t> lastTrustUpdateTime;  // 记录每个邻居上次信任更新时间

        // 添加路径选择概率相关参数
        double probabilityBias = 1.5;      // 概率选择偏向因子
        bool useProbabilisticSelection = true;  // 是否使用概率选择

        // 添加历史路径选择记录和惩罚因子
        std::map<L3Address, L3Address> lastSelectedPath;  // 目的地址->上次选择的下一跳
        double repeatPathPenalty = 0.8;    // 重复路径选择惩罚因子

        // 路径差异性评估
        struct PathRecord {
            std::vector<L3Address> nodes;  // 路径上的所有节点
            simtime_t lastUsed;           // 上次使用时间
        };
        std::map<L3Address, std::map<L3Address, PathRecord>> pathRecords;  // 目的地->(下一跳->路径记录)
        double overlapThreshold = 0.4;     // 路径重叠度阈值

        // 增强的转发行为评估
        std::map<L3Address, double> forwardingImportance;    // 邻居转发重要性
        std::map<L3Address, double> forwardingConsistency;   // 邻居转发一致性
        int forwEvalWindow = 20;           // 评估窗口大小(数据包数)

        // 邻居节点状态跟踪
        struct NeighborStatus {
            simtime_t lastHeardTime;       // 上次收到Hello或其他消息的时间
            bool isDead;                   // 是否认为节点已死亡
            bool isNew;                    // 是否为新发现的邻居
            bool wasDeadBefore;            // 是否曾经被标记为死亡
            double lastEnergy;             // 上次报告的能量值

            NeighborStatus() :
                lastHeardTime(SIMTIME_ZERO),
                isDead(false),
                isNew(true),
                wasDeadBefore(false),
                lastEnergy(0.0) {}
        };
        std::map<L3Address, NeighborStatus> neighborStatusMap;  // 邻居状态映射
        double deadNeighborRatio = 0.0;                         // 死亡邻居比率
        cMessage *neighborTimeoutMsg = nullptr;                 // 邻居超时检查消息
        double highDeathRatioThreshold = 0.3;                   // 高死亡率阈值
        bool lastExtendedTOPSISDecision = true;                 // 上次扩展TOPSIS决策

        // 定义死亡邻居比率信号
        static simsignal_t deadNeighborRatioSignal;            // 死亡邻居比率信号
        static simsignal_t topsisStrategyChangeSignal;         // TOPSIS策略变更信号

        //  关于节点死亡相关
        bool nodeDeathReported = false;      // 节点是否已报告死亡

        // 半数节点死亡监测（静态变量用于全局统计）
        static int totalNodeCount;           // 总节点数
        static int deadNodeCount;            // 死亡节点数
        static bool halfNodesDeadReported;   // 是否已报告半数节点死亡
        static simtime_t halfNodesDeadTime;  // 半数节点死亡时间

        // 能量相关的信号
        static simsignal_t nodeDeathSignal;  // 节点死亡信号
        static simsignal_t halfNodesDeadTimeSignal;  // 半数节点死亡时间信号

        // Hello接收记录结构
        struct HelloReceptionRecord {
            std::deque<bool> recentReceptions;  // 最近Hello接收记录，true表示收到
            simtime_t lastHelloTime;            // 上次收到Hello的时间
        };

        // 跟踪Hello接收情况的映射
        std::map<L3Address, HelloReceptionRecord> helloReceptionHistory;
        int helloHistorySize = 3;  // 记录最近几次Hello情况
        double helloTrustDecayBase = 0.7;  // Hello信任衰减基数

  protected:
    void handleMessageWhenUp(cMessage *msg) override;
    void initialize(int stage) override;
    virtual int numInitStages() const override { return NUM_INIT_STAGES; }

    /* 路由发现 */
    void startRouteDiscovery(const L3Address& target, unsigned int timeToLive = 0);
    void completeRouteDiscovery(const L3Address& target);
    bool hasOngoingRouteDiscovery(const L3Address& destAddr);
    void cancelRouteDiscovery(const L3Address& destAddr);

    /* 路由管理 */
    void updateRoutingTable(IRoute *route, const L3Address& nextHop, unsigned int hopCount, bool hasValidDestNum, unsigned int destSeqNum, bool isActive, simtime_t lifeTime);
    IRoute *createRoute(const L3Address& destAddr, const L3Address& nextHop, unsigned int hopCount, bool hasValidDestNum, unsigned int destSeqNum, bool isActive, simtime_t lifeTime);
    bool updateValidRouteLifeTime(const L3Address& destAddr, simtime_t lifetime);
    void scheduleExpungeRoutes();
    void expungeRoutes();

    /*AOMDV路由管理*/
    void updateRoutingTableWithMultiplePaths(IRoute *route, const L3Address& nextHop, unsigned int hopCount,
                                            const L3Address& lastHop, bool hasValidDestNum, unsigned int destseqNum,
                                            bool isActive, simtime_t lifeTime, double pathTrust = 1.0,
                                            double pathMinEnergy = 0.0, double pathAvgEnergy = 0.0, int energyNodeCount = 1);

    void addAlternatePath(IRoute *route, const L3Address& nextHop, unsigned int hopCount,
                         const L3Address& lastHop, simtime_t lifeTime, double pathTrust = 1.0,
                         double pathMinEnergy = 0.0, double pathAvgEnergy = 0.0, int energyNodeCount = 1);

    bool switchToAlternatePath(IRoute *route);
    unsigned int getBroadcastHopCount() const { return broadcastHopCount; }

    /* 控制包创建器 */
    const Ptr<RrepAck> createRREPACK();
    const Ptr<Rrep> createHelloMessage();
    const Ptr<Rreq> createRREQ(const L3Address& destAddr);
    const Ptr<Rrep> createRREP(const Ptr<Rreq>& rreq, IRoute *destRoute, IRoute *originatorRoute, const L3Address& sourceAddr);
    const Ptr<Rrep> createGratuitousRREP(const Ptr<Rreq>& rreq, IRoute *originatorRoute);
    const Ptr<Rerr> createRERR(const std::vector<UnreachableNode>& unreachableNodes);

    /* 控制包处理器 */
    void handleRREP(const Ptr<Rrep>& rrep, const L3Address& sourceAddr);
    void handleRREQ(const Ptr<Rreq>& rreq, const L3Address& sourceAddr, unsigned int timeToLive);
    void handleRERR(const Ptr<const Rerr>& rerr, const L3Address& sourceAddr);
    void handleHelloMessage(const Ptr<Rrep>& helloMessage);
    void handleRREPACK(const Ptr<const RrepAck>& rrepACK, const L3Address& neighborAddr);

    /* 控制包发送方法 */
    void sendRREQ(const Ptr<Rreq>& rreq, const L3Address& destAddr, unsigned int timeToLive);
    void sendRREPACK(const Ptr<RrepAck>& rrepACK, const L3Address& destAddr);
    void sendRREP(const Ptr<Rrep>& rrep, const L3Address& destAddr, unsigned int timeToLive);
    void sendGRREP(const Ptr<Rrep>& grrep, const L3Address& destAddr, unsigned int timeToLive);

    /*控制包转发器 */
    void forwardRREP(const Ptr<Rrep>& rrep, const L3Address& destAddr, unsigned int timeToLive);
    void forwardRREQ(const Ptr<Rreq>& rreq, unsigned int timeToLive);

    /* 自消息处理器 */
    void handleRREPACKTimer();
    void handleBlackListTimer();
    void sendHelloMessagesIfNeeded();
    void handleWaitForRREP(WaitForRrep *rrepTimer);

    /* 处理路由错误的通用函数 */
    void sendRERRWhenNoRouteToForward(const L3Address& unreachableAddr);
    void handleLinkBreakSendRERR(const L3Address& unreachableAddr);
    virtual void receiveSignal(cComponent *source, simsignal_t signalID, cObject *obj, cObject *details) override;

    /* Netfilter钩子*/
    Result ensureRouteForDatagram(Packet *datagram);
    virtual Result datagramPreRoutingHook(Packet *datagram) override { Enter_Method("datagramPreRoutingHook"); return ensureRouteForDatagram(datagram); }
    virtual Result datagramForwardHook(Packet *datagram) override;
    virtual Result datagramPostRoutingHook(Packet *datagram) override { return ACCEPT; }
    virtual Result datagramLocalInHook(Packet *datagram) override { return ACCEPT; }
    virtual Result datagramLocalOutHook(Packet *datagram) override { Enter_Method("datagramLocalOutHook"); return ensureRouteForDatagram(datagram); }
    void delayDatagram(Packet *datagram);

    /*  辅助函数 */
    L3Address getSelfIPAddress() const;
    void sendAODVPacket(const Ptr<AodvControlPacket>& packet, const L3Address& destAddr, unsigned int timeToLive, double delay);
    void processPacket(Packet *pk);
    void clearState();
    void checkIpVersionAndPacketTypeCompatibility(AodvControlPacketType packetType);

    /* UDP回调接口 */
    virtual void socketDataArrived(UdpSocket *socket, Packet *packet) override;
    virtual void socketErrorArrived(UdpSocket *socket, Indication *indication) override;
    virtual void socketClosed(UdpSocket *socket) override;

    /* 生命周期 */
    virtual void handleStartOperation(LifecycleOperation *operation) override;
    virtual void handleStopOperation(LifecycleOperation *operation) override;
    virtual void handleCrashOperation(LifecycleOperation *operation) override;

   /*添加访问器方法
    long getNumRouteRequests() const { return numRouteRequests; }
    long getNumRouteReplies() const { return numRouteReplies; }
    long getNumRouteErrors() const { return numRouteErrors; }*/

    //存储节点对其邻居的链路值
    double calculateLinkTrust(const L3Address& neighbor);
    void recordPacketForwarding(const L3Address& neighbor, bool wasForwarded);
    void updateAllLinkTrust();
    void printAllLinkTrustInfo();




    // 添加新的方法声明
    std::vector<double> calculatePathProbabilities(const std::vector<AodvRouteData::PathInfo>& paths);
    void applyTrustDecay(const L3Address& neighbor);

    // 添加实现
    virtual bool handleOperationStage(LifecycleOperation *operation, IDoneCallback *doneCallback) override
    {
        Enter_Method("handleOperationStage");

        if (dynamic_cast<ModuleStartOperation *>(operation)) {
            handleStartOperation(operation);
            return true;
        }
        else if (dynamic_cast<ModuleStopOperation *>(operation)) {
            handleStopOperation(operation);
            return true;
        }
        else if (dynamic_cast<ModuleCrashOperation *>(operation)) {
            handleCrashOperation(operation);
            return true;
        }

        return true;
    }
    virtual void finish() override;
    // 获取能耗统计
    double getTotalRreqEnergy() const { return totalRreqEnergy; }
    double getTotalRrepEnergy() const { return totalRrepEnergy; }
    double getTotalRerrEnergy() const { return totalRerrEnergy; }
    double getTotalControlMsgEnergy() const { return totalControlMsgEnergy; }

    //节点死亡检测和通知
    virtual void checkAndReportNodeDeath();
    //检查是否达到半数节点死亡
    virtual void checkHalfNodesDead();

    // 添加自适应TOPSIS相关方法
    virtual bool shouldUseExtendedTOPSIS();                // 判断是否应该使用扩展TOPSIS
    virtual void updateDeadNeighborRatio();                // 更新死亡邻居比率
    virtual void handleNeighborTimeout(cMessage *msg);     // 处理邻居超时
    virtual void checkNeighborTimeouts();                  // 检查所有邻居超时

    // 添加新方法
    double calculatePathOverlap(const PathRecord& path1, const PathRecord& path2);
    bool hasExcessiveOverlap(const L3Address& destination, const L3Address& nextHop, const PathRecord& newPath);
    double getForwardingImportance(const L3Address& neighbor);
    double getForwardingConsistency(const L3Address& neighbor);
    void recordPathUse(const L3Address& destination, const L3Address& nextHop);
    void updatePathRecord(const L3Address& destination, const L3Address& nextHop, const std::vector<L3Address>& path);
    double calculateHelloReceptionTrust(const L3Address& neighbor);
    double calculateCompositeTrust(const L3Address& neighbor);
    void checkMissedHellos();

  public:
    Aodv();
    virtual ~Aodv();
    long getNumRouteRequests() const { return numRouteRequests; }
    long getNumRouteReplies() const { return numRouteReplies; }
    long getNumRouteErrors() const { return numRouteErrors; }
    long getNumRouteProtocalnumbers()const{ return  numRouteRequests + numRouteReplies + numRouteErrors;  }
    long getNumPathSwiches() const { return numPathSwitches; }
    long getNumTopsisUsed() const { return numTopsisUsed; }  // 获取TOPSIS使用次数
    long getNumPathSwitchAttempts() const { return numPathSwitchAttempts; } // 获取尝试切换路径次数

};

} // namespace aodv
} // namespace inet

#endif

