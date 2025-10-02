//
// Copyright (C) 2014 OpenSim Ltd.
//
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#include "inet/routing/aodv/AodvRouteData.h"

namespace inet {
namespace aodv {

std::string AodvRouteData::str() const
{
    std::ostringstream out;
    out << "isActive = " << isActive()
        << ", hasValidDestNum = " << hasValidDestNum()
        << ", destNum = " << getDestSeqNum()
        <<",  advertisedHopCount ="<<getAdvertisedHopCount()
        << ", lifetime = " << getLifeTime()
        << ", pathCount = "<<getPathCount();
    const std::set<L3Address>& preList = getPrecursorList();

    if (!preList.empty()) {
        out << ", precursor list: ";
        std::set<L3Address>::const_iterator iter = preList.begin();
        out << *iter;
        for (++iter; iter != preList.end(); ++iter)
            out << "; " << *iter;
    }

    if(!alternatePaths.empty())
    {
        out<<", path: ";
        for (size_t i = 0;i<alternatePaths.size();++i)
        {
            const PathInfo& path= alternatePaths[i];
            out << "[nextHop: " << path.nextHop
                            << ", hopCount: " << path.hopCount
                            << ", lastHop: " << path.lastHop
                            << ", expiryTime: " << path.expiryTime << "]";

                        if (i < alternatePaths.size() - 1)
                            out << ", ";
        }

    }
    return out.str();
};

} // namespace aodv
} // namespace inet

