// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <IOKit/IOService.h>

class IOUserClient;

// 20H392 ABI evidence is recorded in the legacy vtable map and display ABI reports.
// Slots 0 through 167 come from IOService. The declarations below are in slot order.
class IOMobileFramebuffer : public IOService {
    OSDeclareAbstractStructors(IOMobileFramebuffer)

    uint64_t familyPrivate;

public:
    virtual __attribute__((noreturn)) void unclassified168() = 0; // 168
    virtual __attribute__((noreturn)) void unclassified169() = 0; // 169
    virtual __attribute__((noreturn)) void unclassified170() = 0; // 170
    virtual __attribute__((noreturn)) void unclassified171() = 0; // 171
    virtual __attribute__((noreturn)) void unclassified172() = 0; // 172
    virtual __attribute__((noreturn)) void unclassified173() = 0; // 173
    virtual __attribute__((noreturn)) void unclassified174() = 0; // 174
    virtual __attribute__((noreturn)) void unclassified175() = 0; // 175
    virtual __attribute__((noreturn)) void unclassified176() = 0; // 176
    virtual __attribute__((noreturn)) void unclassified177() = 0; // 177
    virtual __attribute__((noreturn)) void unclassified178() = 0; // 178
    virtual __attribute__((noreturn)) void unclassified179() = 0; // 179
    virtual __attribute__((noreturn)) void unclassified180() = 0; // 180
    virtual __attribute__((noreturn)) void unclassified181() = 0; // 181
    virtual IOReturn beforeExternalMethod() = 0; // 182
    virtual __attribute__((noreturn)) void unclassified183() = 0; // 183
    virtual __attribute__((noreturn)) void unclassified184() = 0; // 184
    virtual __attribute__((noreturn)) void unclassified185() = 0; // 185
    virtual __attribute__((noreturn)) void unclassified186() = 0; // 186
    virtual __attribute__((noreturn)) void unclassified187() = 0; // 187
    virtual __attribute__((noreturn)) void unclassified188() = 0; // 188
    virtual __attribute__((noreturn)) void unclassified189() = 0; // 189
    virtual __attribute__((noreturn)) void unclassified190() = 0; // 190
    virtual __attribute__((noreturn)) void unclassified191() = 0; // 191
    virtual __attribute__((noreturn)) void unclassified192() = 0; // 192
    virtual IOReturn releaseClientState(IOUserClient *) = 0; // 193
    virtual __attribute__((noreturn)) void unclassified194() = 0; // 194
    virtual __attribute__((noreturn)) void unclassified195() = 0; // 195
    virtual __attribute__((noreturn)) void unclassified196() = 0; // 196
    virtual __attribute__((noreturn)) void unclassified197() = 0; // 197
    virtual __attribute__((noreturn)) void unclassified198() = 0; // 198
    virtual __attribute__((noreturn)) void unclassified199() = 0; // 199
    virtual __attribute__((noreturn)) void unclassified200() = 0; // 200
    virtual __attribute__((noreturn)) void unclassified201() = 0; // 201
    virtual __attribute__((noreturn)) void unclassified202() = 0; // 202
    virtual __attribute__((noreturn)) void unclassified203() = 0; // 203
    virtual __attribute__((noreturn)) void unclassified204() = 0; // 204
    virtual __attribute__((noreturn)) void unclassified205() = 0; // 205
    virtual __attribute__((noreturn)) void unclassified206() = 0; // 206
    virtual __attribute__((noreturn)) void unclassified207() = 0; // 207
    virtual __attribute__((noreturn)) void unclassified208() = 0; // 208
    virtual __attribute__((noreturn)) void unclassified209() = 0; // 209
    virtual __attribute__((noreturn)) void unclassified210() = 0; // 210
    virtual __attribute__((noreturn)) void unclassified211() = 0; // 211
    virtual __attribute__((noreturn)) void unclassified212() = 0; // 212
    virtual __attribute__((noreturn)) void unclassified213() = 0; // 213
    virtual __attribute__((noreturn)) void unclassified214() = 0; // 214
    virtual __attribute__((noreturn)) void unclassified215() = 0; // 215
    virtual __attribute__((noreturn)) void unclassified216() = 0; // 216
    virtual __attribute__((noreturn)) void unclassified217() = 0; // 217
    virtual __attribute__((noreturn)) void unclassified218() = 0; // 218
    virtual __attribute__((noreturn)) void unclassified219() = 0; // 219
    virtual __attribute__((noreturn)) void unclassified220() = 0; // 220
    virtual __attribute__((noreturn)) void unclassified221() = 0; // 221
    virtual __attribute__((noreturn)) void unclassified222() = 0; // 222
    virtual __attribute__((noreturn)) void unclassified223() = 0; // 223
    virtual __attribute__((noreturn)) void unclassified224() = 0; // 224
    virtual __attribute__((noreturn)) void unclassified225() = 0; // 225
    virtual __attribute__((noreturn)) void unclassified226() = 0; // 226
    virtual __attribute__((noreturn)) void unclassified227() = 0; // 227
    virtual __attribute__((noreturn)) void unclassified228() = 0; // 228
    virtual __attribute__((noreturn)) void unclassified229() = 0; // 229
    virtual __attribute__((noreturn)) void unclassified230() = 0; // 230
    virtual __attribute__((noreturn)) void unclassified231() = 0; // 231
    virtual __attribute__((noreturn)) void unclassified232() = 0; // 232
    virtual __attribute__((noreturn)) void unclassified233() = 0; // 233
    virtual __attribute__((noreturn)) void unclassified234() = 0; // 234
    virtual __attribute__((noreturn)) void unclassified235() = 0; // 235
    virtual __attribute__((noreturn)) void unclassified236() = 0; // 236
    virtual __attribute__((noreturn)) void unclassified237() = 0; // 237
    virtual __attribute__((noreturn)) void unclassified238() = 0; // 238
    virtual __attribute__((noreturn)) void unclassified239() = 0; // 239
    virtual __attribute__((noreturn)) void unclassified240() = 0; // 240
    virtual __attribute__((noreturn)) void unclassified241() = 0; // 241
    virtual __attribute__((noreturn)) void unclassified242() = 0; // 242
    virtual __attribute__((noreturn)) void unclassified243() = 0; // 243
    virtual __attribute__((noreturn)) void unclassified244() = 0; // 244
    virtual __attribute__((noreturn)) void unclassified245() = 0; // 245
    virtual void getDisplayDimensions(uint32_t *, uint32_t *) = 0; // 246
    virtual __attribute__((noreturn)) void unclassified247() = 0; // 247
    virtual __attribute__((noreturn)) void unclassified248() = 0; // 248
    virtual __attribute__((noreturn)) void unclassified249() = 0; // 249
    virtual __attribute__((noreturn)) void unclassified250() = 0; // 250
    virtual __attribute__((noreturn)) void unclassified251() = 0; // 251
};

static_assert(sizeof(IOService) == 136 && sizeof(IOMobileFramebuffer) == 144);
