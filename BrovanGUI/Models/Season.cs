using System.Globalization;

namespace BrovanGUI.Models
{
    public enum Season
    {
        Classic,
        Ramadan,
        Christmas,
        Halloween,
    }

    public static class Seasons
    {
        private const int Ramadan = 9;

        public static Season Of(DateTime Date)
        {
            if (HijriYearOfRamadan(Date) != 0)
                return Season.Ramadan;

            return Date.Month switch
            {
                12 => Season.Christmas,
                10 => Season.Halloween,
                _ => Season.Classic,
            };
        }

        // A sighted start can differ from the calculated one by a day.
        public static int HijriYearOfRamadan(DateTime Date)
        {
            UmAlQuraCalendar Calendar = new UmAlQuraCalendar();
            if (Date < Calendar.MinSupportedDateTime || Date > Calendar.MaxSupportedDateTime || Calendar.GetMonth(Date) != Ramadan)
                return 0;

            return Calendar.GetYear(Date);
        }
    }
}
