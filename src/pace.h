/* Hands a guest's packets to the host's game at an even pace.
 *
 * Both consoles run at 60 frames a second with unrelated phases. A packet that arrives about when
 * the game reads its socket falls into this frame or the next by chance, so the host handles 0 or 2
 * steps of the guest in many frames and the walk animation jerks. The game sends at the end of every
 * frame, which is the moment furthest from its next read that we can see: hold every packet for the
 * same short time so that they arrive there. Times are microseconds of one monotonic clock. */
#ifndef MCD_PACE_H
#define MCD_PACE_H
#include <stdbool.h>
#include <stdint.h>

#define MCD_PACE_LEARN 30      /* frames to watch before holding anything */
#define MCD_PACE_LOST 100000   /* no frame seen for this long: loading, do not hold */

typedef struct {
    int64_t frame;        /* smoothed end of the last frame */
    int64_t seen;         /* last packet of the game */
    int64_t released;     /* never overtake an earlier packet */
    double period, hold;
    unsigned frames;
    bool locked;
} mcd_pace;

static inline double mcd_pace_wrap(double x, double period) {
    while (x >= period / 2) x -= period;
    while (x < -period / 2) x += period;
    return x;
}
/* The game sent a packet to this guest. */
static inline void mcd_pace_frame(mcd_pace *p, int64_t now) {
    int64_t gap = now - p->seen;
    if (p->seen && gap < 5000) return; /* more of the same frame */
    p->seen = now;
    if (!p->frames || gap > MCD_PACE_LOST) {
        *p = (mcd_pace){ .frame = now, .seen = now, .released = p->released, .period = 16683, .frames = 1 };
        return;
    }
    int64_t n = (int64_t)((double)(now - p->frame) / p->period + 0.5);
    if (n < 1) return;
    double error = (double)(now - p->frame) - (double)n * p->period;
    p->frame += (int64_t)((double)n * p->period + 0.1 * error);
    p->period += 0.002 * error / (double)n;
    if (p->period < 8000) p->period = 8000;
    if (p->period > 34000) p->period = 34000;
    if (p->frames < MCD_PACE_LEARN) ++p->frames;
}
/* A packet of the guest arrived now: when may the game have it? */
static inline int64_t mcd_pace_release(mcd_pace *p, int64_t now) {
    int64_t at = now;
    if (p->frames < MCD_PACE_LEARN || now - p->seen > MCD_PACE_LOST) p->locked = false;
    else {
        double error = mcd_pace_wrap((double)(now - p->frame) + (p->locked ? p->hold : 0), p->period);
        if (!p->locked) { p->hold = error > 0 ? p->period - error : -error; p->locked = true; }
        else p->hold -= 0.02 * error;
        /* The clocks drift slowly. Move by a whole frame only well past the limit, not at it. */
        if (p->hold < 0) p->hold += p->period;
        if (p->hold > 1.25 * p->period) p->hold -= p->period;
        at += (int64_t)p->hold;
    }
    if (at < p->released && p->released - now < 50000) at = p->released;
    return p->released = at;
}
#endif
