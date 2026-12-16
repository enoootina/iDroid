// SPDX-License-Identifier: GPL-3.0-or-later
import java.awt.Font;
import java.awt.GraphicsEnvironment;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;
import javax.swing.*;

/** Local USB only. The Android-side predicate limits logcat to the package UID, the
 * renderer tag and numeric XHD/XHI lines. Do not fetch a general phone log on failure. */
public final class NetFixMonitor {
    private static final String SERVICES="dev.enoootina.netfix.xnu.services";
    private static final String FOLD="dev.enoootina.netfix.xnu.fold";
    static final String FIXTURE="dev.enoootina.netfix.viewerfixture";
    private static final String PREFIX="^(screen: (ring: )?[0-9]+ frames (shown|posted) in [0-9.]+ s|input: [0-9]+ frames sent, [0-9]+ dropped in 5 s)";
    static final Pattern FRAME = Pattern.compile("^screen: (?:ring: )?([0-9]{1,6}) frames (?:shown|posted) in ([0-9]{1,6}[.][0-9]{1,3}) s(?:,|[;]|$)");
    static final Pattern INPUT = Pattern.compile("^input: ([0-9]{1,7}) frames sent, ([0-9]{1,7}) dropped in 5 s$");

    static final class Counters {
        private final Deque<Double> rates=new ArrayDeque<>();
        private final Deque<int[]> input=new ArrayDeque<>();
        void accept(String line) {
            Matcher m=FRAME.matcher(line);
            if(m.find()) {
                double seconds=Double.parseDouble(m.group(2));
                double rate=Integer.parseInt(m.group(1))/seconds;
                if(seconds>=1 && rate<=500) {
                    if (rates.size()==12) rates.removeFirst();
                    rates.addLast(rate);
                }
            } else if((m=INPUT.matcher(line)).matches()) {
                if(input.size()==12) input.removeFirst();
                input.addLast(new int[]{Integer.parseInt(m.group(1)),Integer.parseInt(m.group(2))});
            }
        }
        String report() {
            if(rates.isEmpty() && input.isEmpty()) return "В буфере Android нет показателей. Записи могли уже исчезнуть.";
            StringBuilder result=new StringBuilder();
            if(rates.isEmpty()) result.append("Замеров кадров нет.");
            else {
                result.append("Кадр/с по интервалам, от старых к новым\n");
                int i=0;
                for(double n:rates) {
                    if(i>0) result.append(i%6==0 ? "\n" : "   ");
                    result.append(String.format(Locale.ROOT,"%.1f",n));
                    i++;
                }
            }
            if(input.isEmpty()) return result.append("\nНет измерений ввода.").toString();
            int sent=0, dropped=0;
            for(int[] n:input){sent+=n[0]; dropped+=n[1];}
            return result.append("\nПакеты ввода за ").append(input.size()).append(" интервалов\nПередано — ")
                    .append(sent).append("   Пропущено — ").append(dropped).toString();
        }
    }

    private static Path adb() throws IOException {
        boolean win=System.getProperty("os.name","").toLowerCase(Locale.ROOT).startsWith("windows");
        String home=System.getProperty("user.home");
        List<String> dirs=new ArrayList<>();
        for(String env:new String[]{"ANDROID_HOME","ANDROID_SDK_ROOT"}) {
            String s=System.getenv(env);
            if(s!=null && !s.isEmpty()) dirs.add(s);
        }
        if(win && System.getenv("LOCALAPPDATA")!=null)
            dirs.add(Path.of(System.getenv("LOCALAPPDATA"),"Android","Sdk").toString());
        dirs.add(home+"/Android/Sdk");
        dirs.add(home+"/Library/Android/sdk");
        for(String dir:dirs) {
            Path f=Path.of(dir,"platform-tools",win ? "adb.exe" : "adb");
            if(f.isAbsolute() && Files.isRegularFile(f) && Files.isExecutable(f)) return f;
        }
        throw new FileNotFoundException();
    }

    private final Path binary;
    private final boolean fixture;
    NetFixMonitor(Path binary,boolean fixture) { this.binary=binary; this.fixture=fixture; }

    private void read(String command, java.util.function.Consumer<String> visitor) throws Exception {
        ProcessBuilder b = new ProcessBuilder(binary.toString());
        if (fixture) b.command().addAll(Arrays.asList("-s","emulator-5554"));
        else b.command().add("-d");
        b.command().addAll(Arrays.asList("shell",command));
        b.redirectError(ProcessBuilder.Redirect.DISCARD);
        b.environment().remove("ADB_SERVER_SOCKET");
        b.environment().remove("ANDROID_ADB_SERVER_ADDRESS");
        Process p=b.start();
        ExecutorService worker=Executors.newSingleThreadExecutor();
        try {
            Future<?> lines=worker.submit(()->{
                try(BufferedReader in=new BufferedReader(new InputStreamReader(p.getInputStream(),StandardCharsets.UTF_8))) {
                    String s;
                    while ((s=in.readLine())!=null) if(s.length()<=400) visitor.accept(s.trim());
                } catch(IOException e) { throw new UncheckedIOException(e); }
            });
            if(!p.waitFor(15,TimeUnit.SECONDS) || p.exitValue()!=0) throw new IOException();
            lines.get(2,TimeUnit.SECONDS);
        } finally { p.destroyForcibly(); worker.shutdownNow(); }
    }

    String forPackage(String pkg,String label) throws Exception {
        if(fixture ? !pkg.equals(FIXTURE) : !pkg.equals(SERVICES) && !pkg.equals(FOLD))
            throw new IllegalArgumentException();
        final String[] uid={null};
        Pattern re=Pattern.compile("package:"+Pattern.quote(pkg)+"\\s+uid:([0-9]{4,10})");
        read("cmd package list packages --user current -U "+pkg,line->{
            Matcher m=re.matcher(line);
            if(m.matches()) uid[0]=m.group(1);
        });
        if(uid[0]==null) return "";
        long app=Long.parseLong(uid[0])%100000;
        if(app<10000 || app>19999) throw new IOException();
        Counters result=new Counters();
        read("logcat -d -b main -v raw --uid="+uid[0]+" -e '"+PREFIX+"' 'hosted:I' '*:S'",result::accept);
        return "NetFix "+label+"\n"+result.report()+"\n\n";
    }

    static String collect() {
        try {
            NetFixMonitor tool=new NetFixMonitor(adb(),false);
            String current=tool.forPackage(FOLD,"0.6");
            String previous=tool.forPackage(SERVICES,"0.5");
            if((previous+current).isEmpty()) return "На подключённом телефоне не найдены NetFix 0.5 и 0.6.";
            return current+previous+"Показаны только сохранившиеся интервалы. Они могут включать\nпростой и разные запуски. Это не частота обновления экрана.";
        } catch(FileNotFoundException e) {
            return "Не найден ADB. Проверьте SDK Platform-Tools и путь ANDROID_HOME.";
        } catch(Exception e) {
            return "Не удалось получить счётчики. Подключите один телефон по USB\nи проверьте, что он доступен в Android Studio. Данные не отправлялись.";
        }
    }

    public static void main(String[] args) {
        if(GraphicsEnvironment.isHeadless() || Arrays.asList(args).contains("--console")) {
            System.out.println(collect()); return;
        }
        try { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName()); } catch(Exception ignored) {}
        String[] actions={"Обновить","Закрыть"};
        while(true){
            JTextArea view=new JTextArea(collect());
            view.setFont(new Font(Font.SANS_SERIF,Font.PLAIN,15));
            view.setEditable(false); view.setOpaque(false); view.setLineWrap(true);
            view.setWrapStyleWord(true); view.setColumns(58); view.setRows(16);
            int answer=JOptionPane.showOptionDialog(null,view,"NetFix  •  Кадры и ввод по USB",
                    JOptionPane.DEFAULT_OPTION,JOptionPane.PLAIN_MESSAGE,null,actions,actions[1]);
            if(answer!=0) return;
        }
    }
}
