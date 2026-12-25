/**
 * Template UI strings, Indonesian default + English.
 *
 * Resolution order is explicit and total: a supported requested locale
 * wins, anything else (missing, malformed, unsupported, over-long)
 * falls back to Indonesian — never to a raw key and never to an
 * attacker-controlled string reflected into the page. Both dictionaries
 * are complete by construction: `en` is typed `Record<MessageKey,
 * string>`, so a missing English string is a compile error, and the
 * runtime lookup still falls back to the Indonesian string if a value
 * is somehow empty.
 */

export const SUPPORTED_LOCALES = ["id", "en"] as const;
export type Locale = (typeof SUPPORTED_LOCALES)[number];
export const DEFAULT_LOCALE: Locale = "id";

const id = {
  skipToContent: "Lewati ke konten",
  catalogTitle: "Katalog",
  catalogHeading: "Produk",
  searchLabel: "Cari produk",
  searchPlaceholder: "Nama produk…",
  searchButton: "Cari",
  categoryLabel: "Kategori",
  allCategories: "Semua kategori",
  priceLabel: "Harga",
  stockLabel: "Stok",
  stockOut: "Habis",
  stockAvailable: "tersedia",
  productDetail: "Lihat detail",
  backToCatalog: "Kembali ke katalog",
  noResults: "Tidak ada produk yang cocok.",
  previousPage: "Sebelumnya",
  nextPage: "Berikutnya",
  pageLabel: "Halaman",
  inquiryHeading: "Hubungi kami",
  inquiryName: "Nama",
  inquiryContact: "Kontak (WA/email)",
  inquiryMessage: "Pesan",
  inquirySubmit: "Kirim pesan",
  inquiryThanks: "Terima kasih, pesan Anda terkirim.",
  adminHeading: "Admin produk",
  adminName: "Nama produk",
  adminDescription: "Deskripsi",
  adminPrice: "Harga (rupiah)",
  adminStock: "Stok",
  adminStatus: "Status",
  adminCategory: "Kategori",
  adminSave: "Simpan",
  adminDelete: "Hapus",
  adminLoginDisabled:
    "Login kata sandi nonaktif secara bawaan. Aktifkan hanya dengan persetujuan biaya CPU eksplisit, atau gunakan passkey/identitas terverifikasi.",
  statusDraft: "Draf",
  statusPublished: "Terbit",
  statusArchived: "Arsip",
  notFoundTitle: "Tidak ditemukan",
  notFoundBody: "Halaman atau produk ini tidak ada.",
  languageLabel: "Bahasa",
} as const;

export type MessageKey = keyof typeof id;

const en: Record<MessageKey, string> = {
  skipToContent: "Skip to content",
  catalogTitle: "Catalog",
  catalogHeading: "Products",
  searchLabel: "Search products",
  searchPlaceholder: "Product name…",
  searchButton: "Search",
  categoryLabel: "Category",
  allCategories: "All categories",
  priceLabel: "Price",
  stockLabel: "Stock",
  stockOut: "Out of stock",
  stockAvailable: "available",
  productDetail: "View details",
  backToCatalog: "Back to catalog",
  noResults: "No matching products.",
  previousPage: "Previous",
  nextPage: "Next",
  pageLabel: "Page",
  inquiryHeading: "Contact us",
  inquiryName: "Name",
  inquiryContact: "Contact (WhatsApp/email)",
  inquiryMessage: "Message",
  inquirySubmit: "Send message",
  inquiryThanks: "Thank you, your message was sent.",
  adminHeading: "Product admin",
  adminName: "Product name",
  adminDescription: "Description",
  adminPrice: "Price (rupiah)",
  adminStock: "Stock",
  adminStatus: "Status",
  adminCategory: "Category",
  adminSave: "Save",
  adminDelete: "Delete",
  adminLoginDisabled:
    "Password login is off by default. Enable it only with explicit CPU-cost acknowledgement, or use a passkey/vetted identity.",
  statusDraft: "Draft",
  statusPublished: "Published",
  statusArchived: "Archived",
  notFoundTitle: "Not found",
  notFoundBody: "This page or product does not exist.",
  languageLabel: "Language",
};

export const MESSAGES: Readonly<Record<Locale, Readonly<Record<MessageKey, string>>>> =
  Object.freeze({ id: Object.freeze(id), en: Object.freeze(en) });

/**
 * Resolve an untrusted locale hint (query param, cookie, Accept-Language
 * first tag) to a supported locale. Only the primary subtag is read,
 * case-insensitively; over-long or non-string input falls back.
 */
export function resolveLocale(hint: unknown): Locale {
  if (typeof hint !== "string" || hint.length === 0 || hint.length > 64) return DEFAULT_LOCALE;
  const primary = hint.split(",")[0]?.trim().split("-")[0]?.toLowerCase();
  return primary === "en" ? "en" : DEFAULT_LOCALE;
}

export function translate(locale: Locale, key: MessageKey): string {
  const value = MESSAGES[locale][key];
  return value.length > 0 ? value : MESSAGES[DEFAULT_LOCALE][key];
}

/** Bound translator for renderers: `const t = translator(locale)`. */
export function translator(locale: Locale): (key: MessageKey) => string {
  return (key) => translate(locale, key);
}
