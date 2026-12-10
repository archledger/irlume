/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright the irlume contributors. */

/* Loads an ONNX Runtime library the way irlume does, by its path and only
 * after the telemetry switch is set, and runs one inference through API
 * level 24, the level irlume's Rust binding requests. The build runs it on
 * the packed archive before anything is published, and the design's network
 * trace runs it on other libraries as the positive control. The calls follow
 * include/onnxruntime_c_api.h of the archive it is compiled against.
 *
 * Usage: ort-runtime-smoke <libonnxruntime.so> <model.onnx>
 * Exit: 0 the session ran, 1 the library refused, 2 usage. */
#include <onnxruntime_c_api.h>

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

static const OrtApi *api;

/* Prints a failed call's message and returns 1 from the enclosing function. */
#define CHECK(call)                                                     \
    do {                                                                \
        OrtStatus *status_ = (call);                                    \
        if (status_ != NULL) {                                          \
            fprintf(stderr, "ort-runtime-smoke: %s failed: %s\n", #call, \
                    api->GetErrorMessage(status_));                     \
            api->ReleaseStatus(status_);                                \
            return 1;                                                   \
        }                                                               \
    } while (0)

int main(int argc, char **argv) {
    /* irlume's one rule for every program (ADR-0044): the switch is set before
     * anything loads the runtime. The validation's positive control is a
     * throwaway copy of this file without these lines. */
    if (setenv("ORT_DISABLE_TELEMETRY", "1", 1) != 0) {
        fprintf(stderr, "ort-runtime-smoke: cannot set ORT_DISABLE_TELEMETRY\n");
        return 1;
    }
    OrtEnv *env = NULL;
    OrtSessionOptions *options = NULL;
    OrtSession *session = NULL;
    OrtTypeInfo *type = NULL;
    const OrtTensorTypeAndShapeInfo *info = NULL;
    OrtMemoryInfo *memory = NULL;
    OrtAllocator *allocator = NULL;
    OrtValue *input = NULL;
    OrtValue *output = NULL;
    char *in_name = NULL;
    char *out_name = NULL;
    float *data = NULL;
    int64_t dims[8];
    size_t count = 0, i, elements = 1;
    enum ONNXTensorElementDataType element;
    const OrtApiBase *base = NULL;
    const OrtApiBase *(*get_api_base)(void) = NULL;
    const char *version = NULL;
    void *library = NULL;

    if (argc != 3) {
        fprintf(stderr, "usage: %s <libonnxruntime.so> <model.onnx>\n", argv[0]);
        return 2;
    }
    /* Loaded by its path and never linked into this program: linked, the
     * runtime would be mapped before main runs, and when it first read the
     * switch would be its own affair. */
    library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (library == NULL) {
        fprintf(stderr, "ort-runtime-smoke: cannot load %s: %s\n", argv[1], dlerror());
        return 1;
    }
    /* POSIX lets the address dlsym returns be held in a function pointer. */
    get_api_base = (const OrtApiBase *(*)(void))dlsym(library, "OrtGetApiBase");
    if (get_api_base == NULL) {
        fprintf(stderr, "ort-runtime-smoke: %s has no OrtGetApiBase\n", argv[1]);
        return 1;
    }
    base = get_api_base();
    if (base == NULL || base->GetApi == NULL || base->GetVersionString == NULL) {
        fprintf(stderr, "ort-runtime-smoke: %s: OrtGetApiBase gives no API table\n", argv[1]);
        return 1;
    }
    version = base->GetVersionString();
    if (version == NULL) {
        fprintf(stderr, "ort-runtime-smoke: %s: GetVersionString gives no version\n", argv[1]);
        return 1;
    }
    api = base->GetApi(24);
    if (api == NULL) {
        fprintf(stderr, "ort-runtime-smoke: ONNX Runtime %s has no API level 24\n", version);
        return 1;
    }
    printf("ort-runtime-smoke: ONNX Runtime %s, API level 24\n", version);

    CHECK(api->CreateEnv(ORT_LOGGING_LEVEL_WARNING, "irlume-smoke", &env));
    CHECK(api->CreateSessionOptions(&options));
    CHECK(api->CreateSession(env, argv[2], options, &session));

    /* The input's name, type and shape come from the session. */
    CHECK(api->CreateCpuMemoryInfo(OrtDeviceAllocator, OrtMemTypeDefault, &memory));
    CHECK(api->CreateAllocator(session, memory, &allocator));
    CHECK(api->SessionGetInputName(session, 0, allocator, &in_name));
    CHECK(api->SessionGetOutputName(session, 0, allocator, &out_name));
    CHECK(api->SessionGetInputTypeInfo(session, 0, &type));
    /* `info` points into `type`: release the type only after the shape is read. */
    CHECK(api->CastTypeInfoToTensorInfo(type, &info));
    CHECK(api->GetTensorElementType(info, &element));
    if (element != ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT) {
        fprintf(stderr, "ort-runtime-smoke: the input's element type is %d, not float32\n",
                (int)element);
        return 1;
    }
    CHECK(api->GetDimensionsCount(info, &count));
    if (count > sizeof dims / sizeof dims[0]) {
        fprintf(stderr, "ort-runtime-smoke: the input has %zu dimensions\n", count);
        return 1;
    }
    CHECK(api->GetDimensions(info, dims, count));
    api->ReleaseTypeInfo(type);
    /* The recognizer's batch dimension is dynamic: one input is run. */
    if (count > 0 && dims[0] <= 0) {
        dims[0] = 1;
    }
    for (i = 0; i < count; i++) {
        if (dims[i] <= 0) {
            fprintf(stderr, "ort-runtime-smoke: input dimension %zu is %lld, not fixed\n", i,
                    (long long)dims[i]);
            return 1;
        }
        elements *= (size_t)dims[i];
    }
    data = calloc(elements, sizeof *data);
    if (data == NULL) {
        fprintf(stderr, "ort-runtime-smoke: out of memory\n");
        return 1;
    }
    CHECK(api->CreateTensorWithDataAsOrtValue(memory, data, elements * sizeof *data, dims, count,
                                              ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT, &input));
    {
        const char *const in_names[] = {in_name};
        const char *const out_names[] = {out_name};
        const OrtValue *const inputs[] = {input};
        CHECK(api->Run(session, NULL, in_names, inputs, 1, out_names, 1, &output));
    }
    printf("ort-runtime-smoke: ran %s once: input %zu element(s), output present: %s\n", argv[2],
           elements, output != NULL ? "yes" : "no");

    api->ReleaseValue(output);
    api->ReleaseValue(input);
    api->ReleaseAllocator(allocator);
    api->ReleaseMemoryInfo(memory);
    api->ReleaseSession(session);
    api->ReleaseSessionOptions(options);
    api->ReleaseEnv(env);
    free(data);
    return 0;
}
