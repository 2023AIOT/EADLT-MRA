//
// Copyright (C) 2014 OpenSim Ltd.
//
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#ifndef __INET_AODVROUTEDATA_H
#define __INET_AODVROUTEDATA_H

#include <set>
#include <vector>
#include <algorithm>

#include "inet/networklayer/common/L3Address.h"

namespace inet {
namespace aodv {

class INET_API AodvRouteData : public cObject
{
public:
    struct PathInfo{
        L3Address nextHop;//下一条地址
        unsigned int hopCount;//跳数
        L3Address lastHop;//最后一条的地址，用于确保路径链路不相交
        simtime_t expiryTime;//路径过期时间
        double pathTrust;
        double pathMinEnergy;       // 路径中最小剩余能量
        double pathAvgEnergy;       // 路径平均剩余能量
        int energyNodeCount;        // 能量统计节点数

        PathInfo(): hopCount(0), expiryTime(SIMTIME_ZERO), pathTrust(1.0),
                    pathMinEnergy(0.0), pathAvgEnergy(0.0), energyNodeCount(1) {}
        PathInfo(const L3Address &nextHop, unsigned int hopCount, const L3Address &lastHop,
                simtime_t expiryTime, double pathTrust = 1.0, double pathMinEnergy = 0.0,
                double pathAvgEnergy = 0.0, int energyNodeCount = 1):
            nextHop(nextHop), hopCount(hopCount), lastHop(lastHop), expiryTime(expiryTime),
            pathTrust(pathTrust), pathMinEnergy(pathMinEnergy), pathAvgEnergy(pathAvgEnergy),
            energyNodeCount(energyNodeCount) {};
    };
protected:
    //添加对多路径支持的数据结构
    std::vector<PathInfo>alternatePaths;//存储多条路径
    std::set<L3Address> precursorList;//先驱列表
    bool active;
    bool repariable;
    bool beingRepaired;
    bool validDestNum;
    unsigned int destSeqNum;
    simtime_t lifeTime; // expiration or deletion time of the route
    unsigned int advertisedHopCount;//AOMDV:已通告的跳数，用于路由更新


  public:

    AodvRouteData()
    {
        active = true;
        repariable = false;
        beingRepaired = false;
        validDestNum = true;
        lifeTime = SIMTIME_ZERO;
        destSeqNum = 0;
        advertisedHopCount=0;
    }

    virtual ~AodvRouteData() {}

    unsigned int getDestSeqNum() const { return destSeqNum; }
    void setDestSeqNum(unsigned int destSeqNum) { this->destSeqNum = destSeqNum; }
    bool hasValidDestNum() const { return validDestNum; }
    void setHasValidDestNum(bool hasValidDestNum) { this->validDestNum = hasValidDestNum; }
    bool isBeingRepaired() const { return beingRepaired; }
    void setIsBeingRepaired(bool isBeingRepaired) { this->beingRepaired = isBeingRepaired; }
    bool isRepariable() const { return repariable; }
    void setIsRepariable(bool isRepariable) { this->repariable = isRepariable; }
    const simtime_t& getLifeTime() const { return lifeTime; }
    void setLifeTime(const simtime_t& lifeTime) { this->lifeTime = lifeTime; }
    bool isActive() const { return active; }
    void setIsActive(bool active) { this->active = active; }
    void addPrecursor(const L3Address& precursorAddr) { precursorList.insert(precursorAddr); }
    const std::set<L3Address>& getPrecursorList() const { return precursorList; }
    virtual std::string str() const;
    //AOMDV :获取和设置已经通告的跳数
    unsigned int getAdvertisedHopCount() const {return advertisedHopCount;}
    void setAdvertisedHopCount(unsigned int hopCount){this->advertisedHopCount = hopCount;}

    //添加多路径相关的方法
    void addPath(const L3Address& nextHop,unsigned int hopCount, const L3Address& lastHop, simtime_t expiryTime,
                 double pathTrust = 1.0, double pathMinEnergy = 0.0, double pathAvgEnergy = 0.0, int energyNodeCount = 1)
    {
        //检查是否已经存在相同的nextHop的路径
        for(auto& path: alternatePaths)
        {
            //检查已存在的路径
            if(path.nextHop==nextHop)
            {
                path.hopCount = hopCount;
                path.lastHop = lastHop;
                path.expiryTime = expiryTime;
                path.pathTrust = pathTrust;
                path.pathMinEnergy = pathMinEnergy;
                path.pathAvgEnergy = pathAvgEnergy;
                path.energyNodeCount = energyNodeCount;
                return;
            }
        }
        alternatePaths.push_back(PathInfo(nextHop, hopCount, lastHop, expiryTime, pathTrust,
                                         pathMinEnergy, pathAvgEnergy, energyNodeCount));
    }
    //获取所有路径
    const std::vector<PathInfo>& getPaths() const{
        return alternatePaths;
    }
    //获取最短路径，跳数最小的路径
    PathInfo *getBestPath()
    {
        if(alternatePaths.empty())
            return nullptr;
        auto bestPath = std::min_element(alternatePaths.begin(), alternatePaths.end(),
                    [](const PathInfo& a, const PathInfo& b) {
                        return a.hopCount < b.hopCount;
                    });

                return &(*bestPath);
    }

    // 移除过期路径
       void removeExpiredPaths(simtime_t currentTime) {
           alternatePaths.erase(
               std::remove_if(alternatePaths.begin(), alternatePaths.end(),
                   [currentTime](const PathInfo& path) {
                       return path.expiryTime <= currentTime;
                   }),
               alternatePaths.end());
       }

       // 移除特定下一跳的路径
          void removePath(const L3Address& nextHop) {
              alternatePaths.erase(
                  std::remove_if(alternatePaths.begin(), alternatePaths.end(),
                      [&nextHop](const PathInfo& path) {
                          return path.nextHop == nextHop;
                      }),
                  alternatePaths.end());
          }
       //获取路径数量
          size_t getPathCount() const{
              return alternatePaths.size();
          }
        //检查链路是否存在链路不相交的路径
          bool hasLinkDisjointPath(const L3Address &lastHop)const{
              for (const auto& path:alternatePaths)
              {
                  if(path.lastHop==lastHop)
                  {
                      return true;
                  }
                  return false;
              }
          }
          //获取所有有效路径
          std::vector<PathInfo> getVaildPaths(simtime_t currentTime)const
          {
              std::vector<PathInfo>validPaths;
              for(const auto& path:alternatePaths)
              {
                  if (path.expiryTime > currentTime)
                  {
                      validPaths.push_back(path);
                  }
                  return validPaths;
              }
          }
          // 添加获取最可信路径的方法
     PathInfo *getMostTrustedPath() {
              if(alternatePaths.empty())
                  return nullptr;
              auto trustedPath = std::max_element(alternatePaths.begin(), alternatePaths.end(),
                          [](const PathInfo& a, const PathInfo& b) {
                              return a.pathTrust < b.pathTrust;
                          });

                      return &(*trustedPath);
          }

    // 添加清除所有路径的方法
    void clearPaths() {
        alternatePaths.clear();
    }
};

} // namespace aodv
} // namespace inet

#endif

