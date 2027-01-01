/* Two consoles with their own clocks: how many of the guest's steps does each frame of the host get? */
#include "pace.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

#define FRAMES 20000
#define LONGEST (16683 * 5 / 4) /* where mcd_pace_release goes back by a frame */
static int64_t noise(int64_t range) { return range ? rand() % (2 * range + 1) - range : 0; }
/* Share of host frames that do not get exactly one step, in percent. */
static double uneven(bool paced, int64_t phase, int64_t jitter, double drift, int64_t host_period, int64_t *delay) {
    static int steps[FRAMES + 8];
    for (int i = 0; i < FRAMES + 8; ++i) steps[i] = 0;
    mcd_pace p = {0};
    int64_t start = 1000000, sum = 0, last = 0;
    int sent = 0;
    for (int i = 0; i < FRAMES; ++i) {
        int64_t end = start + i * host_period + 7000 + noise(2000); /* the game's answer */
        for (;; ++sent) {
            int64_t in = start + phase + (int64_t)(sent * (16683 + drift)) + noise(jitter);
            if (in > end) break;
            int64_t out = paced ? mcd_pace_release(&p, in) : in;
            assert(out >= in && out - in <= 2 * 16683 + 8000 && (!paced || out >= last));
            last = out; sum += out - in;
            int64_t frame = (out - start + host_period - 1) / host_period; /* read at the next start */
            if (frame >= 0 && frame < FRAMES + 8) ++steps[frame];
        }
        mcd_pace_frame(&p, end); mcd_pace_frame(&p, end + 300);
    }
    int bad = 0;
    for (int i = 200; i < FRAMES - 8; ++i) bad += steps[i] != 1;
    if (delay) *delay = sum / (sent ? sent : 1);
    return 100.0 * bad / (FRAMES - 208);
}
int main(void) {
    srand(7);
    double before = uneven(false, 16600, 3000, 0, 16683, NULL);
    assert(before > 30); /* the reported case */
    for (int64_t phase = 0; phase < 16683; phase += 500) {
        int64_t delay;
        double after = uneven(true, phase, 3000, 0, 16683, &delay);
        if (after >= 1 || delay > LONGEST) printf("phase %lld: %.2f%% delay %lld\n", (long long)phase, after, (long long)delay);
        assert(after < 1 && delay <= LONGEST);
    }
    /* Slightly different clocks: a whole frame is skipped now and then, never many in a row. */
    assert(uneven(true, 0, 3000, 2, 16683, NULL) < 1);
    assert(uneven(true, 0, 3000, -2, 16683, NULL) < 1);
    /* Never hold while the game is silent, and never forever. */
    mcd_pace p = {0};
    assert(mcd_pace_release(&p, 500) == 500);
    for (int64_t t = 1000; t < 2000000; t += 16683) mcd_pace_frame(&p, t);
    assert(mcd_pace_release(&p, 2200000) == 2200000);
    printf("PASS: one step of the guest per frame (%.0f%% of the frames were uneven before)\n", before);
    return 0;
}
