import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts'

type ChartDatum = {
  event: string
  count: number
}

export default function EventChart({ data }: { data: ChartDatum[] }) {
  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={data} margin={{ top: 12, right: 8, left: -18, bottom: 5 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="#29292D" vertical={false} />
        <XAxis dataKey="event" tick={{ fill: '#A1A1AA', fontSize: 11 }} axisLine={false} tickLine={false} />
        <YAxis tick={{ fill: '#A1A1AA', fontSize: 11 }} axisLine={false} tickLine={false} />
        <Tooltip
          cursor={{ fill: '#1B1B1E' }}
          contentStyle={{ background: '#141416', border: '1px solid #3A3A3F', borderRadius: 8, color: '#FFFFFF' }}
          labelStyle={{ color: '#A1A1AA' }}
        />
        <Bar dataKey="count" fill="#C6F432" radius={[4, 4, 0, 0]} />
      </BarChart>
    </ResponsiveContainer>
  )
}
