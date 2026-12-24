// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef IDROID_MAC_DISPLAY_FIT_H
#define IDROID_MAC_DISPLAY_FIT_H

#include <math.h>

// Compare logical desktop sizes in points. Relative errors treat a mode twice
// as large and a mode half as large equally on both axes.
static inline double mac_mode_error(double w, double h, double target_w, double target_h) {
  if (w <= 0 || h <= 0 || target_w <= 0 || target_h <= 0) return INFINITY;
  double x = log(w / target_w), y = log(h / target_h);
  return x*x + y*y;
}
#endif
