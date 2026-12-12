/* SPDX-License-Identifier: Apache-2.0
 * Shared start gate for the standalone and composite key tests. No worker
 * uses the test harness counters; the caller checks the result after join. */
#ifndef ED301_PARALLEL_KEY_H
#define ED301_PARALLEL_KEY_H

#include <pthread.h>
#include "harness_common.h"

#define LIFECYCLE_SIGNERS 4
#ifdef ED301_COMPOSITE_TEST
/* One additional worker owns fresh private duplicates. */
# define LIFECYCLE_THREADS (LIFECYCLE_SIGNERS + 1)
#else
# define LIFECYCLE_THREADS LIFECYCLE_SIGNERS
#endif
#define LIFECYCLE_THREAD_ROUNDS 16

typedef struct lifecycle_gate_st {
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    int arrived;
    int start;
    int abort;
} LIFECYCLE_GATE;

typedef struct lifecycle_worker_st LIFECYCLE_WORKER;
typedef int (*LIFECYCLE_ROUND)(const LIFECYCLE_WORKER *worker, int round);

struct lifecycle_worker_st {
    LIFECYCLE_GATE *gate;
    OSSL_LIB_CTX *libctx;
    EVP_PKEY *shared_key;
    EVP_PKEY *public_key;
    LIFECYCLE_ROUND run;
    int index;
    int failed;
};

static int lifecycle_gate_wait(LIFECYCLE_GATE *gate)
{
    int proceed;

    if (pthread_mutex_lock(&gate->mutex) != 0)
        return 0;
    gate->arrived++;
    pthread_cond_broadcast(&gate->condition);
    while (!gate->start && !gate->abort)
        pthread_cond_wait(&gate->condition, &gate->mutex);
    proceed = !gate->abort;
    pthread_mutex_unlock(&gate->mutex);
    return proceed;
}

static void *lifecycle_shared_key_worker(void *argument)
{
    LIFECYCLE_WORKER *worker = argument;
    int round;

    if (!lifecycle_gate_wait(worker->gate)) {
        worker->failed = 1;
        return NULL;
    }
    for (round = 0; round < LIFECYCLE_THREAD_ROUNDS; round++) {
        if (!worker->run(worker, round)) {
            worker->failed = 1;
            break;
        }
    }
    return NULL;
}

static int lifecycle_parallel_shared_key(
    OSSL_LIB_CTX *libctx,
    EVP_PKEY *shared_key,
    EVP_PKEY *public_key,
    LIFECYCLE_ROUND run)
{
    pthread_t threads[LIFECYCLE_THREADS];
    LIFECYCLE_WORKER workers[LIFECYCLE_THREADS];
    LIFECYCLE_GATE gate = {
        PTHREAD_MUTEX_INITIALIZER,
        PTHREAD_COND_INITIALIZER,
        0,
        0,
        0
    };
    int created = 0;
    int ok = 1;
    int index;

    memset(workers, 0, sizeof(workers));
    for (index = 0; index < LIFECYCLE_THREADS; index++) {
        workers[index].gate = &gate;
        workers[index].libctx = libctx;
        workers[index].shared_key = shared_key;
        workers[index].public_key = public_key;
        workers[index].run = run;
        workers[index].index = index;
        if (pthread_create(&threads[index], NULL,
                lifecycle_shared_key_worker, &workers[index]) != 0) {
            ok = 0;
            break;
        }
        created++;
    }

    pthread_mutex_lock(&gate.mutex);
    if (ok) {
        while (gate.arrived < created)
            pthread_cond_wait(&gate.condition, &gate.mutex);
        gate.start = 1;
    } else {
        gate.abort = 1;
    }
    pthread_cond_broadcast(&gate.condition);
    pthread_mutex_unlock(&gate.mutex);

    for (index = 0; index < created; index++) {
        if (pthread_join(threads[index], NULL) != 0
                || workers[index].failed)
            ok = 0;
    }
    if (created != LIFECYCLE_THREADS)
        ok = 0;
    pthread_cond_destroy(&gate.condition);
    pthread_mutex_destroy(&gate.mutex);
    return ok;
}

#endif
