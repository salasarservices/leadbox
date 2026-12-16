export default function ComingSoon({ title }: { title: string }) {
  return (
    <>
      <div className="head"><div><h1>{title}</h1></div></div>
      <div className="card empty"><b>This screen is being built.</b><p className="mut">It follows the approved mock-up and will appear here soon.</p></div>
    </>
  );
}
