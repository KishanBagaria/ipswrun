// Exercises Accelerate's BLAS, LAPACK and vDSP matrix routines, which Apple's libBLAS dispatches
// to the AMX coprocessor on every supported macOS and iOS release. Also runs BLAS on two pthreads
// concurrently to verify per-thread AMX register-file isolation.
#include <Accelerate/Accelerate.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static void check_sgemm(void) {
    enum { M = 37, N = 41, K = 35 };
    float A[M * K], B[K * N], C[M * N];
    for (int i = 0; i < M * K; i++) A[i] = (float)((i * 7 + 3) % 19 - 9) * 0.25f;
    for (int i = 0; i < K * N; i++) B[i] = (float)((i * 11 + 5) % 23 - 11) * 0.125f;
    for (int i = 0; i < M * N; i++) C[i] = (float)((i * 5) % 13 - 6) * 0.5f;

    float ref[M * N];
    for (int r = 0; r < M; r++) {
        for (int c = 0; c < N; c++) {
            double acc = 0.0;
            for (int k = 0; k < K; k++) acc += (double)A[r * K + k] * (double)B[k * N + c];
            ref[r * N + c] = (float)(1.5 * acc - 0.5 * (double)C[r * N + c]);
        }
    }
    cblas_sgemm(CblasRowMajor, CblasNoTrans, CblasNoTrans, M, N, K, 1.5f, A, K, B, N, -0.5f, C, N);
    float max_err = 0.0f;
    double sum = 0.0;
    for (int i = 0; i < M * N; i++) {
        float err = fabsf(C[i] - ref[i]);
        if (err > max_err) max_err = err;
        sum += C[i];
    }
    printf("sgemm %dx%dx%d: ok=%d sum=%.3f\n", M, N, K, max_err < 1e-4f, sum);
}

static void check_dgemm(void) {
    enum { M = 33, N = 29, K = 31 };
    double A[M * K], B[K * N], C[M * N];
    for (int i = 0; i < M * K; i++) A[i] = (double)((i * 13 + 1) % 29 - 14) * 0.125;
    for (int i = 0; i < K * N; i++) B[i] = (double)((i * 17 + 7) % 31 - 15) * 0.0625;
    for (int i = 0; i < M * N; i++) C[i] = (double)((i * 3) % 11 - 5) * 0.25;

    double ref[M * N];
    for (int r = 0; r < M; r++) {
        for (int c = 0; c < N; c++) {
            double acc = 0.0;
            for (int k = 0; k < K; k++) acc += A[r * K + k] * B[k * N + c];
            ref[r * N + c] = 2.0 * acc + 0.75 * C[r * N + c];
        }
    }
    cblas_dgemm(CblasRowMajor, CblasNoTrans, CblasNoTrans, M, N, K, 2.0, A, K, B, N, 0.75, C, N);
    double max_err = 0.0, sum = 0.0;
    for (int i = 0; i < M * N; i++) {
        double err = fabs(C[i] - ref[i]);
        if (err > max_err) max_err = err;
        sum += C[i];
    }
    printf("dgemm %dx%dx%d: ok=%d sum=%.6f\n", M, N, K, max_err < 1e-11, sum);
}

static void check_gemv(void) {
    enum { M = 40, N = 36 };
    double A[M * N], x[N], y[M];
    for (int i = 0; i < M * N; i++) A[i] = (double)((i * 5 + 2) % 17 - 8) * 0.25;
    for (int i = 0; i < N; i++) x[i] = (double)(i - 18) * 0.5;
    for (int i = 0; i < M; i++) y[i] = (double)i * 0.1;
    double ref[M];
    for (int r = 0; r < M; r++) {
        double acc = 0.0;
        for (int c = 0; c < N; c++) acc += A[r * N + c] * x[c];
        ref[r] = 1.25 * acc + 0.5 * y[r];
    }
    cblas_dgemv(CblasRowMajor, CblasNoTrans, M, N, 1.25, A, N, x, 1, 0.5, y, 1);
    double max_err = 0.0;
    for (int i = 0; i < M; i++) {
        double err = fabs(y[i] - ref[i]);
        if (err > max_err) max_err = err;
    }
    printf("dgemv %dx%d: ok=%d y[0]=%.4f y[%d]=%.4f\n", M, N, max_err < 1e-11, y[0], M - 1, y[M - 1]);
}

static void check_vdsp(void) {
    enum { M = 24, N = 24, P = 24 };
    float A[M * P], B[P * N], C[M * N];
    for (int i = 0; i < M * P; i++) A[i] = (float)(i % 11 - 5) * 0.5f;
    for (int i = 0; i < P * N; i++) B[i] = (float)(i % 13 - 6) * 0.25f;
    vDSP_mmul(A, 1, B, 1, C, 1, M, N, P);
    double max_err = 0.0, sum = 0.0;
    for (int r = 0; r < M; r++) {
        for (int c = 0; c < N; c++) {
            double acc = 0.0;
            for (int k = 0; k < P; k++) acc += (double)A[r * P + k] * (double)B[k * N + c];
            double err = fabs((double)C[r * N + c] - acc);
            if (err > max_err) max_err = err;
            sum += C[r * N + c];
        }
    }
    printf("vDSP_mmul %dx%dx%d: ok=%d sum=%.3f\n", M, N, P, max_err < 1e-4, sum);
}

static void check_lapack(void) {
    // Solve A * x = b for a diagonally dominant 20x20 system using LAPACK dgesv_.
    enum { N = 20 };
    __CLPK_integer n = N, nrhs = 1, lda = N, ldb = N, info = 0;
    __CLPK_integer ipiv[N];
    double A[N * N], Aorig[N * N], b[N], borig[N];
    for (int c = 0; c < N; c++) {
        for (int r = 0; r < N; r++) {
            double v = (r == c) ? (double)(N + 5 + r) : (double)(((r * 7 + c * 3) % 9) - 4) * 0.25;
            A[c * N + r] = v;
            Aorig[c * N + r] = v;
        }
        b[c] = (double)(c + 1) * 0.5;
        borig[c] = b[c];
    }
    dgesv_(&n, &nrhs, A, &lda, ipiv, b, &ldb, &info);
    double max_res = 0.0;
    for (int r = 0; r < N; r++) {
        double ax = 0.0;
        for (int c = 0; c < N; c++) ax += Aorig[c * N + r] * b[c];
        double res = fabs(ax - borig[r]);
        if (res > max_res) max_res = res;
    }
    printf("dgesv %dx%d: info=%d ok=%d x[0]=%.6f\n", N, N, (int)info, info == 0 && max_res < 1e-11, b[0]);
}

struct worker_arg {
    int id;
    int ok;
};

static void *worker(void *arg) {
    struct worker_arg *w = (struct worker_arg *)arg;
    enum { N = 24 };
    double A[N * N], B[N * N], C[N * N];
    for (int i = 0; i < N * N; i++) {
        A[i] = (double)((i + w->id * 3) % 7 - 3);
        B[i] = (double)((i * 2 + w->id) % 5 - 2);
        C[i] = 0.0;
    }
    cblas_dgemm(CblasRowMajor, CblasNoTrans, CblasNoTrans, N, N, N, 1.0, A, N, B, N, 0.0, C, N);
    double max_err = 0.0;
    for (int r = 0; r < N; r++) {
        for (int c = 0; c < N; c++) {
            double acc = 0.0;
            for (int k = 0; k < N; k++) acc += A[r * N + k] * B[k * N + c];
            double err = fabs(C[r * N + c] - acc);
            if (err > max_err) max_err = err;
        }
    }
    w->ok = (max_err < 1e-11);
    return NULL;
}

static void check_threads(void) {
    struct worker_arg a = {1, 0}, b = {2, 0};
    pthread_t ta, tb;
    pthread_create(&ta, NULL, worker, &a);
    pthread_create(&tb, NULL, worker, &b);
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);
    printf("threaded dgemm: ok=%d,%d\n", a.ok, b.ok);
}

int main(void) {
    check_sgemm();
    check_dgemm();
    check_gemv();
    check_vdsp();
    check_lapack();
    check_threads();
    return 0;
}
