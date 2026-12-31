/****************************************************************************
 * net/netdev/netdev_default.c
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.  The
 * ASF licenses this file to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance with the
 * License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.  See the
 * License for the specific language governing permissions and limitations
 * under the License.
 *
 ****************************************************************************/

/****************************************************************************
 * Included Files
 ****************************************************************************/

#include <nuttx/config.h>

#include <nuttx/net/netdev.h>

#include "utils/utils.h"
#include "netdev/netdev.h"
#include "inet/inet.h"

/****************************************************************************
 * Private Functions
 ****************************************************************************/

/****************************************************************************
 * Name: netdev_has_router
 *
 * Description:
 *   Return true if the device has a default router (IPv4 or IPv6).
 *
 ****************************************************************************/

static bool netdev_has_router(FAR struct net_driver_s *dev)
{
#ifdef CONFIG_NET_IPv4
  if (!net_ipv4addr_cmp(dev->d_draddr, INADDR_ANY))
    {
      return true;
    }
#endif

#ifdef CONFIG_NET_IPv6
  if (!net_ipv6addr_cmp(dev->d_ipv6draddr, g_ipv6_unspecaddr))
    {
      return true;
    }
#endif

  return false;
}

/****************************************************************************
 * Public Functions
 ****************************************************************************/

/****************************************************************************
 * Name: netdev_default
 *
 * Description:
 *   Return the default network device: the first device in the device
 *   list that is up and has a default router or, if there is none, the
 *   first device that is up.  The loopback and CAN devices are not used.
 *   REVISIT:  Perhaps the default device should be a device name
 *   configuration option?
 *
 *   So why is this here:  It represents my current though for what to do
 *   if a socket is connected with INADDY_ANY.  In this case, I suppose we
 *   should use the IP address associated with some default device???
 *
 * Input Parameters:
 *   NULL
 *
 * Returned Value:
 *  Pointer to default network driver on success; null on failure
 *
 ****************************************************************************/

FAR struct net_driver_s *netdev_default(void)
{
  FAR struct net_driver_s *ret = NULL;
  FAR struct net_driver_s *dev;

  /* Examine each registered network device.  A device with a default
   * router is preferred, so that a device without one (a tunnel such as
   * tun0 or wg0) does not take the traffic meant for that router only
   * because it was registered first.
   */

  netdev_list_lock();
  for (dev = g_netdevices; dev; dev = dev->flink)
    {
      if (!IFF_IS_UP(dev->d_flags) ||
          dev->d_lltype == NET_LL_LOOPBACK ||
          dev->d_lltype == NET_LL_CAN)
        {
          continue;
        }

      if (netdev_has_router(dev))
        {
          ret = dev;
          break;
        }

      if (ret == NULL)
        {
          ret = dev;
        }
    }

  netdev_list_unlock();
  return ret;
}
