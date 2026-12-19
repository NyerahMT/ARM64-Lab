#ifndef MXB_VIEWPORT_BRIDGE_H
#define MXB_VIEWPORT_BRIDGE_H
#include "../../runtime/mxb_gl_surface.h"
#include "../../runtime/mxb_gl_win64_abi.h"
#include "../../runtime/mxb_gl_indexed_probe.h"
#include "../../runtime/mxb_gl_texture.h"
#include "../../runtime/mxb_gl_texture_probe.h"
#include "../../runtime/mxb_standalone_imports.h"
#include "../../runtime/mxb_standalone_asset_session.h"
#include "../../runtime/mxb_standalone_winmain.h"
#include "../../runtime/mxb_observed_session.h"
#include "../../runtime/mxb_observed_graphics.h"
/* Available only in the source-only AOT fixture configuration. */
int mxb_ios_aot_self_test(void);
/* Private game build supplies the actual generated dispatcher and probe. */
int mxb_ios_game_code_probe(void);
int mxb_ios_game_session_init(mxb_observed_session *,mxb_observed_memory *,
    mxb_startup_imports *,const mxb_observed_import_site *,size_t,
    uint64_t entry,uint64_t stack,uint64_t stop);
#endif
