#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#pragma pack(push, 1)
typedef struct {
    WORD e_magic;
    WORD e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc, e_ss, e_sp, e_csum, e_ip, e_cs;
    WORD e_lfarlc, e_ovno;
    WORD e_res[4];
    WORD e_oemid, e_oeminfo;
    WORD e_res2[10];
    DWORD e_lfanew;
} DOS_HEADER;

typedef struct {
    WORD machine, nsections;
    DWORD timdate, ptrsym, nsyms;
    WORD opthdrsize, characteristics;
} FILE_HEADER;

typedef struct {
    WORD magic; BYTE major, minor;
    DWORD textsize, initdata, uninit, entry, baseofcode;
    DWORD64 imagebase;
    DWORD sectalign, filealign;
    WORD osmaj, osmin, imgmaj, imgmin, subsmaj, subsmin;
    DWORD win32ver, sizeofimage, sizeofheaders, checksum;
    WORD subsystem, dllchars;
    DWORD64 stackreserve, stackcommit, heapreserve, heapcommit;
    DWORD loaderflags, numberofrva;
    DWORD export_rva, export_size;
    DWORD import_rva, import_size;
} OPT_HEADER;

typedef struct {
    BYTE name[8];
    DWORD vs, va, rawsize, rawoff;
    DWORD ptrrel, ptrlinenum;
    WORD nrel, nlinenum;
    DWORD characteristics;
} SECTION;
#pragma pack(pop)

static DWORD rva_to_off(const BYTE *img, DWORD rva) {
    const DOS_HEADER *dos = (const DOS_HEADER *)img;
    const FILE_HEADER *fh = (const FILE_HEADER *)(img + dos->e_lfanew + 4);
    const OPT_HEADER *oh = (const OPT_HEADER *)(img + dos->e_lfanew + 4 + 20);
    const SECTION *secs = (const SECTION *)(img + dos->e_lfanew + 4 + 20 + fh->opthdrsize);
    for (int i = 0; i < fh->nsections; i++)
        if (rva >= secs[i].va && rva < secs[i].va + secs[i].vs)
            return secs[i].rawoff + (rva - secs[i].va);
    return 0;
}

int main(int argc, char **argv) {
    const char *in_path  = argc > 1 ? argv[1] : "builds/contador.exe";
    const char *out_path = argc > 2 ? argv[2] : "builds/contador-injectado.exe";

    FILE *f = fopen(in_path, "rb");
    if (!f) { printf("Erro: nao achei %s\n", in_path); return 1; }
    fseek(f, 0, SEEK_END);
    long img_size = ftell(f);
    fseek(f, 0, SEEK_SET);
    BYTE *img = malloc(img_size);
    if (fread(img, 1, img_size, f) != (size_t)img_size) { printf("Erro de leitura\n"); return 1; }
    fclose(f);

    DOS_HEADER *dos = (DOS_HEADER *)img;
    FILE_HEADER *fh = (FILE_HEADER *)(img + dos->e_lfanew + 4);
    OPT_HEADER *oh = (OPT_HEADER *)(img + dos->e_lfanew + 4 + 20);
    SECTION *secs = (SECTION *)(img + dos->e_lfanew + 4 + 20 + fh->opthdrsize);

    DWORD imp_rva = oh->import_rva, imp_size = oh->import_size;
    DWORD imp_off = rva_to_off(img, imp_rva);
    if (!imp_off) { printf("Erro: import table fora das secoes\n"); return 1; }

    int ndesc = imp_size / 20;
    int null_idx = -1;
    for (int i = 0; i < ndesc; i++) {
        DWORD *d = (DWORD *)(img + imp_off + i * 20);
        if (!d[0] && !d[1] && !d[2] && !d[3] && !d[4]) { null_idx = i; break; }
    }
    if (null_idx < 0) { printf("Erro: sem descriptor nulo\n"); return 1; }

    const char dll_name[] = "injecao.dll";
    const char fn_name[] = "main";
    DWORD name_len = (DWORD)strlen(dll_name) + 1;
    DWORD fn_len = (DWORD)strlen(fn_name) + 1;
    DWORD pad = (4 - (name_len % 4)) % 4;
    DWORD ibn_size = 2 + fn_len;
    DWORD ibn_pad = (4 - (ibn_size % 4)) % 4;
    DWORD append_size = name_len + pad + 20 + 8 + 8 + ibn_size + ibn_pad;
    append_size = (append_size + 15) & ~15;

    BYTE *newdata = calloc(1, append_size);
    memcpy(newdata, dll_name, name_len);
    BYTE *ibn = newdata + name_len + pad + 20 + 8 + 8;
    ibn[0] = 0; ibn[1] = 0;
    memcpy(ibn + 2, fn_name, fn_len);

    SECTION *last = NULL;
    for (int i = 0; i < fh->nsections; i++)
        if (memcmp(secs[i].name, ".idata", 6) == 0) { last = &secs[i]; break; }
    if (!last) last = &secs[fh->nsections - 1];
    DWORD data_off, new_rva_base;
    DWORD slack = last->rawsize - last->vs;
    if (slack >= append_size) {
        data_off = last->rawoff + last->vs;
        new_rva_base = last->va + last->vs;
        last->vs += append_size;
        last->rawsize += append_size;
    } else {
        data_off = (DWORD)img_size;
        new_rva_base = last->va + last->vs;
        last->vs += append_size;
        last->rawsize = (DWORD)(img_size + append_size) - last->rawoff;
    }

    DWORD name_rva  = new_rva_base;
    DWORD null_rva  = new_rva_base + name_len + pad;
    DWORD thunk_rva = null_rva + 20;
    DWORD ibn_rva   = thunk_rva + 16;

    DWORD64 *thunk = (DWORD64 *)(newdata + name_len + pad + 20);
    thunk[0] = ibn_rva;

    DWORD *desc = (DWORD *)(img + imp_off + null_idx * 20);
    desc[0] = thunk_rva;
    desc[1] = 0;
    desc[2] = 0;
    desc[3] = name_rva;
    desc[4] = thunk_rva;

    if (null_idx + 1 < ndesc) {
        DWORD *desc_next = (DWORD *)(img + imp_off + (null_idx + 1) * 20);
        memset(desc_next, 0, 20);
    }

    memcpy(img + data_off, newdata, append_size);

    FILE *out = fopen(out_path, "wb");
    if (!out) { printf("Erro: nao deu pra criar %s\n", out_path); return 1; }
    fwrite(img, 1, img_size, out);
    fclose(out);

    printf("injecao.dll adicionada na PE imports table de %s\n", in_path);
    printf("  Nome 'injecao.dll'  RVA: 0x%08X  offset arquivo: 0x%08X\n", name_rva,  data_off);
    printf("  Descriptor nulo     RVA: 0x%08X  offset arquivo: 0x%08X\n", null_rva,  data_off + name_len + pad);
    printf("  Thunk (FirstThunk)  RVA: 0x%08X  offset arquivo: 0x%08X\n", thunk_rva, data_off + name_len + pad + 20);
    printf("  IMAGE_IMPORT_BY_NAME RVA: 0x%08X  offset arquivo: 0x%08X (hint=0, nome '%s')\n", ibn_rva, data_off + name_len + pad + 20 + 16, fn_name);
    printf("  Descriptor novo em  RVA: 0x%08X  offset arquivo: 0x%08X\n", imp_rva + null_idx * 20, imp_off + null_idx * 20);
    printf("  Gerado: %s\n", out_path);
    return 0;
}

