import dayjs from "dayjs";
import { createRoot } from "react-dom/client";

function App() {
  return <h1>Your orders, as of {dayjs().format("D MMM YYYY")}</h1>;
}

createRoot(document.getElementById("root")).render(<App />);
