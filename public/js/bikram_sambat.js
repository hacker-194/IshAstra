// Dates of the Nepali calendar, for the server and the dashboard.

// Days per month from 1 Baisakh 2070, which was 14 April 2013. No formula gives them: Nepal publishes each year's calendar.
// shortcut: ends with 2083, on 13 April 2027; add a line when the calendar of the next year is published. Later dates have no Nepali date.
const FIRST_YEAR = 2070;
const FIRST_DAY = Date.UTC(2013, 3, 14);
const MONTH_LENGTHS = [
  [31, 31, 31, 32, 31, 31, 29, 30, 30, 29, 30, 30],
  [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
  [31, 32, 31, 32, 31, 30, 30, 29, 30, 29, 30, 30],
  [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 31],
  [31, 31, 31, 32, 31, 31, 30, 29, 30, 29, 30, 30],
  [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
  [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 30],
  [31, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
  [31, 31, 31, 32, 31, 31, 30, 29, 30, 29, 30, 30],
  [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
  [31, 32, 31, 32, 31, 30, 30, 30, 29, 29, 30, 30],
  [31, 32, 31, 32, 31, 30, 30, 30, 29, 30, 29, 31],
  [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
  [31, 31, 32, 31, 31, 31, 30, 29, 30, 29, 30, 30],
];

const MONTHS = {
  en: ['Baisakh', 'Jestha', 'Asar', 'Shrawan', 'Bhadra', 'Ashwin', 'Kartik', 'Mangsir', 'Poush', 'Magh', 'Falgun', 'Chaitra'],
  ne: ['बैशाख', 'जेठ', 'असार', 'श्रावण', 'भदौ', 'असोज', 'कार्तिक', 'मंसिर', 'पुष', 'माघ', 'फागुन', 'चैत'],
};
const NEPAL_TIME = (5 * 60 + 45) * 60_000;
const DAY = 86_400_000;

/** The Nepali date in Nepal at this moment, or null where the calendar is not known. */
export function formatBikramSambat(date = new Date(), locale = 'en') {
  let day = Math.floor((date.getTime() + NEPAL_TIME - FIRST_DAY) / DAY);
  if (!(day >= 0)) return null;
  for (const [i, months] of MONTH_LENGTHS.entries()) {
    for (const [month, length] of months.entries()) {
      if (day < length) {
        const text = `${FIRST_YEAR + i} ${MONTHS[locale][month]} ${day + 1}`;
        return locale === 'ne' ? `${text.replace(/\d/g, (d) => '०१२३४५६७८९'[d])} वि.सं.` : `${text} BS`;
      }
      day -= length;
    }
  }
  return null;
}
