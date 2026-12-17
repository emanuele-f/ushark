// START includes from tshark.c
#include <config.h>

#define WS_LOG_DOMAIN  LOG_DOMAIN_MAIN

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <locale.h>
#include <limits.h>

#include <wsutil/ws_getopt.h>

#include <errno.h>

#ifdef _WIN32
# include <winsock2.h>
#endif

#ifndef _WIN32
#include <signal.h>
#endif

#include <glib.h>

#include <epan/exceptions.h>
#include <epan/epan.h>

#include <wsutil/clopts_common.h>
#include <wsutil/cmdarg_err.h>
#include <ui/urls.h>
#include <wsutil/filesystem.h>
#include <wsutil/file_util.h>
#include <wsutil/socket.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/please_report_bug.h>
#include <wsutil/wslog.h>
#include <wsutil/ws_assert.h>
#include <wsutil/strtoi.h>
#include <cli_main.h>
#include <wsutil/version_info.h>
#include <wiretap/wtap_opttypes.h>

#include "globals.h"
#include <epan/timestamp.h>
#include <epan/packet.h>
#ifdef HAVE_LUA
#include <epan/wslua/init_wslua.h>
#endif
#include <epan/disabled_protos.h>
#include <epan/prefs.h>
#include <epan/column.h>
#include <epan/decode_as.h>
#include <epan/print.h>
#include <epan/addr_resolv.h>
#ifdef HAVE_LIBPCAP
#include "ui/capture_ui_utils.h"
#endif
#include "ui/taps.h"
#include "ui/util.h"
#include "ui/ws_ui_util.h"
#include "ui/decode_as_utils.h"
#include "ui/cli/tshark-tap.h"
#include "ui/cli/tap-exportobject.h"
#include "ui/tap_export_pdu.h"
#include "ui/dissect_opts.h"
#include "ui/failure_message.h"
#if defined(HAVE_LIBSMI)
#include "epan/oids.h"
#endif
#include "epan/maxmind_db.h"
#include <epan/epan_dissect.h>
#include <epan/dfilter/dfilter.h>
#include <epan/tap.h>
#include <epan/stat_tap_ui.h>
#include <epan/conversation_table.h>
#include <epan/srt_table.h>
#include <epan/rtd_table.h>
#include <epan/ex-opt.h>
#include <epan/exported_pdu.h>
#include <epan/secrets.h>

#include "ui/capture_opts.h"

#include "capture/capture-pcap-util.h"

#ifdef HAVE_LIBPCAP
#include "capture/capture_ifinfo.h"
#ifdef _WIN32
#include "capture/capture-wpcap.h"
#endif /* _WIN32 */
#include <capture/capture_session.h>
#include <capture/capture_sync.h>
#include <ui/capture_info.h>
#endif /* HAVE_LIBPCAP */
#include <epan/funnel.h>

#include <wsutil/str_util.h>
#include <wsutil/utf8_entities.h>
#include <wsutil/json_dumper.h>
#include <wsutil/wslog.h>
#ifdef _WIN32
#include <wsutil/win32-utils.h>
#endif

#include "extcap.h"

#ifdef HAVE_PLUGINS
#include <wsutil/codecs.h>
#include <wsutil/plugins.h>
#endif
// END includes from tshark.c

/* ********************************************************** */

#include "ushark.h"
#ifdef HAVE_PCAP
#include <pcap/pcap.h>
#else
#include "pcap.h"
#endif
#include <wiretap/wtap_module.h>
#include <wiretap/pcap-encap.h>

#include <epan/register.h>
#include <epan/dissectors/packet-tls-utils.h>
#include <epan/proto_data.h>
#include "http2.h"

static epan_t *g_epan;
static int proto_tls;
static int proto_http2;

#define init_done() (g_epan != NULL)

struct ushark {
    output_fields_t *output_fields;
    capture_file cfile;
    epan_dissect_t *edt;
    wtap_rec rec;
    json_dumper jdumper;
    GString *json_output;
    int64_t data_offset;
    ushark_data_callbacks_t callbacks;
    bool callback_mode;
    ushark_http2_ctx_t *http2_ctx;

    struct {
        const u_char *pkt;
        const struct pcap_pkthdr *hdr;
    } dissect;

    struct {
        uint32_t cum_bytes;
        frame_data ref_frame;
        frame_data prev_dis_frame;
        frame_data prev_cap_frame;
    } fdata;
};

// NOTE: keep in sync with epan.c
struct epan_session {
    struct packet_provider_data *prov;  /* packet provider data for this session */
    struct packet_provider_funcs funcs; /* functions using that data */
};

/* ********************************************************** */

static const char *
ushark_version(void)
{
    return "1.0";
}

static void
gather_ushark_compile_info(feature_list l)
{
    /* Capture libraries */
    epan_gather_compile_info(l);
}

static void
gather_ushark_runtime_info(feature_list l)
{
#ifdef HAVE_LIBPCAP
    gather_caplibs_runtime_info(l);
#endif

    /* stuff used by libwireshark */
    epan_gather_runtime_info(l);
}

static const nstime_t *
ushark_get_frame_ts(struct packet_provider_data *prov, uint32_t frame_num)
{
    // NOTE: frame_num is always 1 - from frame_ref_num (epan.c)
    //ws_message("ushark_get_frame_ts %u", frame_num);
    if (prov->ref && prov->ref->num == frame_num)
        return &prov->ref->abs_ts;

    if (prov->prev_dis && prov->prev_dis->num == frame_num)
        return &prov->prev_dis->abs_ts;

    if (prov->prev_cap && prov->prev_cap->num == frame_num)
        return &prov->prev_cap->abs_ts;

    if (prov->frames) {
        frame_data *fd = frame_data_sequence_find(prov->frames, frame_num);

        return (fd) ? &fd->abs_ts : NULL;
    }

    return NULL;
}

const char *
ushark_provider_get_interface_name(struct packet_provider_data *prov, uint32_t interface_id, unsigned section_number)
{
    return "ushark";
}

const char *
ushark_provider_get_interface_description(struct packet_provider_data *prov, uint32_t interface_id, unsigned section_number)
{
    return "ushark";
}

static epan_t *
ushark_epan_new()
{
    static const struct packet_provider_funcs funcs = {
        ushark_get_frame_ts,
        NULL, // get_start_ts
        NULL, // get_end_ts
        ushark_provider_get_interface_name,
        ushark_provider_get_interface_description,
        NULL, // get_modified_block
        NULL, // get_process_id
        NULL, // get_process_name
        NULL, // get_process_uuid
    };

    // NOTE: we are passing NULL as packet_provider_data because the dissector
    // will be initialized afterwards. We will set the epan->prov pointer before
    // each dissection (see ushark_dissect)
    return epan_new(NULL, &funcs);
}

// like write_json_preamble, but write json to string
static json_dumper
init_json_to_str(GString *s) {
    json_dumper dumper = {
        .output_string = s,
        .flags = JSON_DUMPER_FLAGS_PRETTY_PRINT
    };
    return dumper;
}

void
ushark_set_pref(const char *name, const char *val)
{
    char buf[PATH_MAX];
    char *errmsg = NULL;

    ws_assert(init_done());

    snprintf(buf, sizeof(buf), "%s:%s", name, val);

    switch (prefs_set_pref(buf, &errmsg)) {
    case PREFS_SET_OK:
        break;

    case PREFS_SET_SYNTAX_ERR:
        ws_warning("%s: syntax error", name);
        break;

    case PREFS_SET_NO_SUCH_PREF:
        ws_warning("%s: no such pref", name);
        break;

    case PREFS_SET_OBSOLETE:
        ws_warning("%s: obsolete", name);
        break;
    }
}

static bool
_compile_dfilter(const char *text, dfilter_t **dfp, const char *caller)
{
    bool ok;
    df_error_t *df_err = NULL;
    char *expanded;

    expanded = dfilter_expand(text, &df_err);
    if (expanded == NULL) {
        g_warning("%s", df_err->msg);
        df_error_free(&df_err);
        return false;
    }

    ok = dfilter_compile_full(expanded, dfp, &df_err, DF_EXPAND_MACROS|DF_OPTIMIZE, caller);
    if (!ok) {
        g_warning("%s", df_err->msg);
        if (df_err->loc.col_start >= 0) {
            char *err_off = ws_strdup_underline(NULL, df_err->loc.col_start, df_err->loc.col_len);
            g_warning("    %s", expanded);
            g_warning("    %s", err_off);
            g_free(err_off);
        }
        df_error_free(&df_err);
    }

    g_free(expanded);
    return ok;
}

#define compile_dfilter(text, dfp)      _compile_dfilter(text, dfp, __func__)

/*
 * Sequential read with offset reporting.
 * Read the next frame in the file and adjust for the multiframe size
 * indication. Report back where reading of this frame started to
 * support subsequent random access read.
 */
static bool
ushark_read(wtap *wth, wtap_rec *rec, int *err, char **err_info,
                    int64_t *data_offset) {
    ushark_t *sk = (ushark_t*) wth->priv;
    uint32_t len = sk->dissect.hdr->len;
    uint32_t caplen = sk->dissect.hdr->caplen;

    *data_offset = sk->data_offset;

    rec->rec_type = REC_TYPE_PACKET;
    rec->rec_type_name = "Packet";
    rec->block = wtap_block_create(WTAP_BLOCK_PACKET);
    rec->presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
    rec->ts.secs = sk->dissect.hdr->ts.tv_sec;
    rec->ts.nsecs = sk->dissect.hdr->ts.tv_usec * 1000;
    rec->rec_header.packet_header.pkt_encap = wth->file_encap;
    rec->rec_header.packet_header.len = len;
    rec->rec_header.packet_header.caplen = caplen;

    ws_buffer_assure_space(&rec->data, caplen);
    memcpy(ws_buffer_start_ptr(&rec->data), sk->dissect.pkt, caplen);
    ws_buffer_increase_length(&rec->data, caplen);
    sk->data_offset += caplen;

    return true;
}

/*
 * Random access read.
 * Read the frame at the given offset in the file. Store the frame data
 * in a buffer and fill in the packet header info.
 */
static bool
ushark_seek(wtap *wth, int64_t seek_off, wtap_rec *rec,
                    int *err, char **err_info) {
    ws_error("ushark: seek-read not supported!");
    return false;
}

// see wtap_open_offline
static wtap *
ushark_wtap_open(ushark_t *sk, unsigned int type) {
    wtap_block_t shb;

    wtap *wth = g_new0(wtap, 1);
    if (!wth)
        return NULL;

    /* initialization */
    wth->ispipe = false;
    wth->file_encap = type;
    wth->subtype_sequential_close = NULL;
    wth->subtype_close = NULL;
    wth->file_tsprec = WTAP_TSPREC_USEC;
    wth->pathname = g_strdup("");
    wth->priv = NULL;
    wth->wslua_data = NULL;
    wth->shb_hdrs = g_array_new(false, false, sizeof(wtap_block_t));
    shb = wtap_block_create(WTAP_BLOCK_SECTION);
    if (shb)
        g_array_append_val(wth->shb_hdrs, shb);

    // necessary to prevent crashing in wtap_close
    wth->shb_iface_to_global = g_array_new(false, false, sizeof(unsigned));
    unsigned iface_base = 0;
    g_array_append_val(wth->shb_iface_to_global, iface_base);

    wth->priv = sk;
    wth->subtype_read = ushark_read;
    wth->subtype_seek_read = ushark_seek;
    wth->file_type_subtype = wtap_pcap_file_type_subtype();
    wth->file_tsprec = WTAP_TSPREC_USEC;

    return wth;
}

// from tshark.c
void
ushark_init()
{
    if (init_done())
        return;

    /* Initialize log handler early so we can have proper logging during startup. */
    ws_log_init(vcmdarg_err, "UShark");

    /* Initialize the version information. */
    ws_init_version_info("UShark", NULL, ushark_version,
                    gather_ushark_compile_info, gather_ushark_runtime_info);

    init_report_failure_message("UShark");

    timestamp_set_type(TS_RELATIVE);
    timestamp_set_precision(TS_PREC_AUTO);
    timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

    /*
     * Libwiretap must be initialized before libwireshark is, so that
     * dissection-time handlers for file-type-dependent blocks can
     * register using the file type/subtype value for the file type.
     */
    wtap_init(true, NULL, NULL, 0);

    /* Register all dissectors; we must do this before checking for the
     "-G" flag, as the "-G" flag dumps information registered by the
     dissectors, and we must do it before we read the preferences, in
     case any dissectors register preferences. */
    static const char* col_fmt[] = {
        "No.",          "%m",
        "Time",         "%t",
        "Delta",        "%Gt",
        "Source",       "%s",
        "Destination",  "%d",
        "Protocol",     "%p",
        "Length",       "%L",
        "Info",         "%i"
    };
    static epan_app_data_t app_data = {
        .env_var_prefix = "USHARK",
        .col_fmt = col_fmt,
        .num_cols = 8,
        .register_func = register_all_protocols,
        .handoff_func = register_all_protocol_handoffs,
    };

    ws_assert(epan_init(NULL, NULL, true, &app_data));

    /* Create new epan session for dissection.
     NOTE: due to the internal call to init_dissection, multiple epan
     instances are not allowed. */
    g_epan = ushark_epan_new();

    /* Load default settings */
    epan_load_settings();

    proto_tls = proto_get_id_by_filter_name("tls");
    ws_assert(proto_tls >= 0);

    proto_http2 = proto_get_id_by_filter_name("http2");
    ws_assert(proto_http2 >= 0);

    /* Disable geo-ip (not needed) */
    ushark_set_pref("ip.use_geoip", "false");
    ushark_set_pref("ipv6.use_geoip", "false");
}

void
ushark_cleanup()
{
    postseq_cleanup_all_protocols();

    epan_free(g_epan);
    epan_cleanup();
    g_epan = NULL;

    wtap_cleanup();
}

ushark_t*
ushark_new(int pcap_encap, const char *dfilter)
{
    ws_assert(init_done());

    ushark_t *sk = g_new0(ushark_t, 1);
    capture_file *cf = &sk->cfile;

    /*
     * Enabled and disabled protocols and heuristic dissectors as per
     * command-line options.
     */
    setup_enabled_and_disabled_protocols();

    /* Build the column format array */
    build_column_format_array(&cf->cinfo, 8 /* num_cols */, true);

    /* Init epan dissector */
    cf->epan = g_epan;
    sk->edt = epan_dissect_new(cf->epan,
                    true /* protocol tree - required for JSON dump */,
                    true /* protocol tree visible - required for JSON dump */);

    cf->provider.wth = ushark_wtap_open(sk, wtap_pcap_encap_to_wtap_encap(pcap_encap));

    /* Init packet buffers */
    wtap_rec_init(&sk->rec, 1514);

    if(dfilter && *dfilter) {
        if(!compile_dfilter(dfilter, &cf->dfcode))
            ws_warning("invalid display filter will be ignored");
    }

    /* Init JSON dumper */
    sk->output_fields = output_fields_new();
    sk->json_output = g_string_sized_new(0);
    sk->jdumper = init_json_to_str(sk->json_output);

    return sk;
}

void
ushark_destroy(ushark_t *sk)
{
    json_dumper_finish(&sk->jdumper);
    g_string_free(sk->json_output, true);
    output_fields_free(sk->output_fields);

    epan_dissect_free(sk->edt);
    wtap_rec_cleanup(&sk->rec);

    col_cleanup(&sk->cfile.cinfo);
    if(sk->cfile.dfcode)
        dfilter_free(sk->cfile.dfcode);

    if (sk->http2_ctx)
        ushark_http2_cleanup(sk->http2_ctx);

    // NOTE: wtap_close frees sk (wth->priv)
    wtap_close(sk->cfile.provider.wth);
}

// from tshark
static bool
process_packet_single_pass(ushark_t *sk, capture_file *cf, epan_dissect_t *edt, int64_t offset,
                wtap_rec *rec, uint32_t tap_flags)
{
    frame_data      fdata;
    bool            passed;

    /* Count this packet. */
    cf->count++;

    /* If we're not running a display filter and we're not printing any
     packet information, we don't need to do a dissection. This means
     that all packets can be marked as 'passed'. */
    passed = true;

    frame_data_init(&fdata, cf->count, rec, offset, sk->fdata.cum_bytes);

    /* If we're going to print packet information, or we're going to
     run a read filter, or we're going to process taps, set up to
     do a dissection and do so.  (This is the one and only pass
     over the packets, so, if we'll be printing packet information
     or running taps, we'll be doing it here.) */
    if (edt) {
        /* If we're running a filter, prime the epan_dissect_t with that
         filter. */
        if (cf->dfcode)
            epan_dissect_prime_with_dfilter(edt, cf->dfcode);

        /* This is the first and only pass, so prime the epan_dissect_t
         with the hfids postdissectors want on the first pass. */
        prime_epan_dissect_with_postdissector_wanted_hfids(edt);

        frame_data_set_before_dissect(&fdata, &cf->elapsed_time,
                        &cf->provider.ref, cf->provider.prev_dis);
        if (cf->provider.ref == &fdata) {
            sk->fdata.ref_frame = fdata;
            cf->provider.ref = &sk->fdata.ref_frame;
        }

        epan_dissect_run_with_taps(edt, cf->cd_t, rec,
                        &fdata, &cf->cinfo);

        /* Run the filter if we have it. */
        if (cf->dfcode)
            passed = dfilter_apply_edt(cf->dfcode, edt);
    }

    if (passed) {
        frame_data_set_after_dissect(&fdata, &sk->fdata.cum_bytes);

        if (sk->callback_mode) {
            // TLS callback mode
            conversation_t *conv = find_conversation_pinfo(&edt->pi, 0);

            // If the flow is HTTP/2, then let wireshark process it, then reasseble
            if (edt->tree && conv && conversation_get_proto_data(conv, proto_http2)) {
                if (!sk->http2_ctx)
                    sk->http2_ctx = ushark_http2_init();

                ushark_http2_process_data(sk->http2_ctx, edt, conv, &sk->callbacks);
            } else {
                SslPacketInfo *proto_data = (SslPacketInfo *) p_get_proto_data(wmem_file_scope(), &edt->pi, proto_tls, 0);

                if (proto_data && sk->callbacks.on_http1_data) {
                    SslRecordInfo *record = proto_data->records;

                    while (record) {
                        // NOTE: use content_len, not plain_data_len: with TLS 1.3, plain_data also contains
                        // the inner content type byte and the padding (RFC 8446, Section 5.2)
                        if ((record->type == SSL_ID_APP_DATA) && (record->content_len > 0))
                            sk->callbacks.on_http1_data(conv->conv_index, record->plain_data, record->content_len);

                        record = record->next;
                    }
                }
            }
        } else {
            // JSON output mode
            // we want to return the JSON of each individual packet
            g_string_truncate(sk->json_output, 0);

            // print_packet(cf, edt);
            write_json_proto_tree(sk->output_fields, print_dissections_expanded,
                        false /* print_hex */,
                        edt, &cf->cinfo, proto_node_group_children_by_json_key /* --no-duplicate-keys */, &sk->jdumper);
        }

        /* this must be set after print_packet() [bug #8160] */
        sk->fdata.prev_dis_frame = fdata;
        cf->provider.prev_dis = &sk->fdata.prev_dis_frame;
    }

    sk->fdata.prev_cap_frame = fdata;
    cf->provider.prev_cap = &sk->fdata.prev_cap_frame;

    if (edt) {
        epan_dissect_reset(edt);
        frame_data_destroy(&fdata);
    }
    return passed;
}

const char*
ushark_dissect(ushark_t *sk, const u_char *pkt, const struct pcap_pkthdr *hdr)
{
    // see capture_input_new_packets
    int err;
    char *err_info;
    int64_t data_offset;
    capture_file *cf = &sk->cfile;
    epan_dissect_t *edt = sk->edt;

    // NOTE: **THIS MAKES ushark_dissect NON-REENTRANT**
    g_epan->prov = &cf->provider;

    // set pointers to packet to dissect
    sk->dissect.pkt = pkt;
    sk->dissect.hdr = hdr;

    bool ret = wtap_read(cf->provider.wth, &sk->rec, &err, &err_info, &data_offset);
    ws_assert(ret);

    bool success = process_packet_single_pass(sk, cf, edt, data_offset, &sk->rec, TL_REQUIRES_NOTHING);
    if (success && !sk->callback_mode)
      return sk->json_output->str;
    else
      return NULL;
}

void ushark_set_callbacks(ushark_t *sk, const ushark_data_callbacks_t *cbs)
{
  sk->callbacks = *cbs;
  sk->callback_mode = true;
}
